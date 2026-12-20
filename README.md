# @vafast/webhook

Vafast 声明式 Webhook 分发中间件：路由声明 `webhook`，在 **HTTP 2xx + JSON** 响应后异步向订阅方推送事件。

完整文档：[Webhook](https://vafast.dev/middleware/webhook)

## 先搞清几个概念

- **eventKey**：事件键。可显式配置，或由路径派生（可配合 `pathPrefix`）。
- **Storage**：查订阅（`findSubscriptions`）+ 写日志（`saveLog`）。
- **Dispatcher**（可选）：真正投递。不传则本地 `fetch` POST；传入则走 `dispatcher.dispatch`。
- **字段处理顺序**：敏感字段 → `include` → `exclude` → `transform` → 追加 `clientIp` / `userAgent` / `timestamp`。

## 安装

```bash
npm install @vafast/webhook
```

## 快速开始

```typescript
import { Server, defineRoute, defineRoutes, serve } from 'vafast'
import { webhook, defineWebhooks } from '@vafast/webhook'

const routes = defineRoutes([
  defineRoute({
    method: 'POST',
    path: '/users',
    name: '创建用户',
    description: '注册成功后通知订阅方',
    webhook: {
      eventKey: 'user.created',
      exclude: ['password'],
    },
    handler: ({ body }) => ({ id: '123', ...body }),
  }),
])

const storage = defineWebhooks([
  {
    eventKey: 'user.created',
    url: 'https://example.com/webhook',
    secret: process.env.WEBHOOK_SECRET!,
  },
])

const server = new Server(routes)
server.use(webhook({ storage }))
serve({ fetch: server.fetch, port: 3000 })
```

简写：`webhook: true` 或 `webhook: {}`。

## 用法

### 路由配置

```typescript
webhook: true
// 或
webhook: {
  eventKey?: string
  include?: string[]   // 白名单
  exclude?: string[]   // 黑名单
  condition?: (data) => boolean
  transform?: (data, req) => Record<string, unknown>
}
```

事件展示名 / 描述来自路由的 **`name` / `description`**，不是 `webhook` 对象内字段。

### 触发条件

1. 响应 `ok`（2xx）
2. `Content-Type` 含 `application/json`
3. 路由注册了 `webhook`
4. `isSuccess(data)` 为真（默认：JSON 对象体）
5. `condition`（若配置）为真

分发在 `setImmediate` 中异步执行，不阻塞响应。

### Storage vs Dispatcher

| 角色 | 职责 |
|------|------|
| Storage | `findSubscriptions` / `saveLog` |
| Dispatcher | 可选代发；不传则本地 `fetch` + HMAC |

```typescript
defineWebhooks([...])           // 内存订阅（支持 auth.* 通配）
createWebhookStorage({...})     // MongoDB
createHttpStorage({...})        // HTTP 远端存储
createHttpDispatcher({...})     // HTTP 代发 /internal/dispatchEvent
```

### 订阅字段（`WebhookSubscription`）

| 字段 | 说明 |
|------|------|
| `id` | 订阅 ID |
| `appId` | 可选；多租户匹配 |
| `eventKey` | 事件键（内存存储支持 `xxx.*`） |
| `endpointUrl` | 投递 URL |
| `secret` | 本地投递 HMAC-SHA256 用 |
| `signSecret` | 透传给 dispatcher / webhook-server |
| `deliveryType` | 如 `generic` / `feishu` / `dingtalk` / `wecom` / `slack` |
| `status` | `enabled` / `disabled` |
| `sourceService` | 来源服务（Mongo/HTTP storage 过滤用） |
| `name` / `type` | 展示 / 分类 |

### HMAC

订阅有 `secret` 且走本地投递时：

```http
X-Webhook-Signature: HMAC-SHA256(bodyString, secret) 的 hex
```

### 重试（`retry`）

总尝试次数 = `(count ?? 0) + 1`。失败后等待 `min(delay * backoff^i, maxDelay)`。

| 字段 | 默认 | 说明 |
|------|------|------|
| `count` | `0` | 失败后再试次数 |
| `delay` | `1000` | 初始间隔 ms |
| `backoff` | `2` | 指数倍数 |
| `maxDelay` | `30000` | 间隔上限 ms |

### 手动分发

签名为 `(storage, logger, options)`：

```typescript
dispatchWebhook(storage, logger, {
  appId,
  eventKey: 'auth.oauth',
  data: { userId, provider },
  req,
})
```

## API

### `webhook(config)` 主要参数

| 参数 | 默认 | 说明 |
|------|------|------|
| `storage` | — | **必填** |
| `dispatcher` | 本地 fetch | 可选 |
| `logger` | console | — |
| `pathPrefix` | `''` | 生成 eventKey 时去掉的前缀 |
| `sourceService` | — | **中间件当前未读取**；请在 storage 工厂上配置 |
| `getAppId` | 不传 | 多租户；默认不读 `app-id` |
| `isSuccess` / `getData` | 默认函数 | 成功判定 / 取载荷 |
| `timeout` | `30000` | 本地投递超时 ms |
| `sensitiveFields` | 见下表 | 始终剔除 |
| `retry` | 不重试 | 见上 |
| `concurrency` | `10` | 同事件并发上限 |

### 默认 `sensitiveFields`

`password`、`token`、`jwtToken`、`refreshToken`、`secret`、`accessToken`、`apiKey`

### 外发请求头

| Header | 说明 |
|--------|------|
| `X-Webhook-Event` | 事件键 |
| `X-Webhook-Event-Id` | 幂等 ID |
| `X-Webhook-Timestamp` | ISO 时间 |
| `X-Webhook-Signature` | 有 `secret` 时的 HMAC |

## 最佳实践

- 生产用持久化 Storage；开发可用 `defineWebhooks`。
- 订阅配 `secret`，接收方校验签名；用 `eventId` 做幂等。
- 微服务：`createHttpStorage` + `createHttpDispatcher`。

## 注意事项

- 只处理 2xx + JSON；redirect / HTML / 非对象 JSON（默认）不自动触发。
- `getAppId` 默认不是读 `app-id`。
- `WebhookMiddlewareConfig.sourceService` 中间件未使用。
- 分发失败不影响原 HTTP 响应。
- `dispatchWebhook` 不走路由级 `include` / `exclude` / `sensitiveFields`。

## 相关链接

- [文档站点 · Webhook](https://vafast.dev/middleware/webhook)
- [@vafast/auth-middleware](../vafast-auth-middleware)

## License

MIT

## Web 运行时

先升级到支持按请求解析路由的 Vafast 核心。用 `getAllWebhookEvents('', req)` 读取当前应用的事件目录。动态路由建议显式指定 eventKey。客户端地址优先取适配器的 `req.ip`。同步签名使用 `@noble/hashes` 计算 HMAC-SHA256，输出十六进制，依赖要求 Node 20.19 或更高版本。

Workers 可给 `webhook` 和 `dispatchWebhook` 传入 `waitUntil: task => ctx.waitUntil(task)`。配置应绑定当前请求的 ctx，也可以用第二个参数 req 选择对应的执行上下文。没有 waitUntil 时，Node 和 Bun 保留异步调度。缺少 setImmediate 的平台会在中间件返回前等待投递，手动调用仍返回 void，需提供 waitUntil 来保证后台任务的生命周期。
