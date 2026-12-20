/**
 * @vafast/webhook - Webhook dispatch middleware for Vafast framework
 *
 * Automatically trigger webhooks based on route configuration.
 * Uses vafast RouteRegistry to query event configurations.
 */
import { defineMiddleware, getRouteRegistry } from 'vafast'
import type { RouteMeta } from 'vafast'
import { hmac } from '@noble/hashes/hmac.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js'
import {
  createHttpDispatcher,
  type WebhookDispatcher,
} from './dispatcher.js'

export {
  createHttpDispatcher,
  type WebhookDeliveryType,
  type WebhookDispatchInput,
  type WebhookDispatchResult,
  type WebhookDispatcher,
  type WebhookDispatchSubscription,
} from './dispatcher.js'

// ============================================
// 扩展 vafast 核心的 RouteExtensions 接口
// ============================================

/**
 * Webhook configuration options (detailed config)
 */
export interface WebhookConfigOptions {
  /** Custom event key (default: auto-generated from path) */
  eventKey?: string
  /** Fields to include in payload (whitelist) */
  include?: string[]
  /** Fields to exclude from payload (blacklist) */
  exclude?: string[]
  /** Condition function to determine if webhook should trigger */
  condition?: (data: Record<string, unknown>) => boolean
  /** Custom transform function for payload */
  transform?: (data: Record<string, unknown>, req: Request) => Record<string, unknown>
}

/**
 * Webhook configuration in route definition
 * 
 * @example
 * // Simple enable with defaults
 * webhook: true
 * 
 * @example
 * // Empty object (same as true)
 * webhook: {}
 * 
 * @example
 * // With custom options
 * webhook: { exclude: ['password'], eventKey: 'custom.event' }
 */
export type WebhookConfig = true | WebhookConfigOptions

/**
 * Webhook 路由扩展类型
 *
 * 用于 withContext 的 TExtensions 泛型参数
 *
 * @example
 * ```typescript
 * import { withContext } from 'vafast'
 * import { WebhookRouteExtensions } from '@vafast/webhook'
 *
 * // 创建支持 webhook 的路由定义器
 * const defineRoute = withContext<MyContext, WebhookRouteExtensions>()
 *
 * defineRoute({
 *   method: 'POST',
 *   path: '/create',
 *   webhook: true,  // TypeScript 严格检查类型
 *   handler: ...
 * })
 * ```
 */
export interface WebhookRouteExtensions {
  /** Webhook 配置：启用后该路由的响应会触发 webhook 事件 */
  readonly webhook?: WebhookConfig
}

/**
 * Webhook event configuration (resolved from route)
 */
export interface WebhookEventConfig {
  eventKey: string
  name: string
  description: string
  category: string
  method: string
  path: string
  config: WebhookConfig
}

/**
 * Webhook event definition (for API responses, without config)
 */
export interface WebhookEventDefinition {
  eventKey: string
  name: string
  description: string
  category: string
  /** 分类中文名（来自父级路由的 name） */
  categoryName?: string
  method: string
  path: string
}

/**
 * Webhook subscription document (from database)
 */
export interface WebhookSubscription {
  id: string
  appId?: string  // Optional for single-tenant apps
  eventKey: string
  endpointUrl: string
  secret?: string
  signSecret?: string
  deliveryType?: 'generic' | 'feishu' | 'dingtalk' | 'wecom' | 'slack' | string
  status: 'enabled' | 'disabled'
  /** Source service identifier (e.g., 'auth', 'billing', 'ones') */
  sourceService?: string
  /** Webhook name (for display) */
  name?: string
  /** Webhook type (for categorization) */
  type?: string
}

/**
 * Webhook log document
 */
export interface WebhookLog {
  /** Unique event ID for idempotency (e.g., 'evt_abc123xyz') */
  eventId: string
  appId?: string  // Optional for single-tenant apps
  webhookId: string
  eventKey: string
  endpointUrl: string
  payload: Record<string, unknown>
  status: 'success' | 'failed'
  statusCode: number | null
  error: string | null
  duration: number
  createdAt: Date
  /** Retry attempt number (0 = first attempt) */
  attempt?: number
  /** Source service identifier (e.g., 'auth', 'billing', 'ones') */
  sourceService?: string
}

/**
 * Storage adapter interface
 */
export interface WebhookStorage {
  /** 
   * Find enabled subscriptions for an event
   * @param appId - App ID (may be undefined for single-tenant apps)
   * @param eventKey - Event key (e.g., 'auth.signIn')
   */
  findSubscriptions(appId: string | undefined, eventKey: string): Promise<WebhookSubscription[]>
  /** Save webhook log */
  saveLog(log: WebhookLog): Promise<void>
}

/**
 * Logger interface
 */
export interface WebhookLogger {
  debug(message: string, meta?: Record<string, unknown>): void
  info(message: string, meta?: Record<string, unknown>): void
  warn(message: string, meta?: Record<string, unknown>): void
  error(message: string, meta?: Record<string, unknown>): void
}

/**
 * Handler JSON 响应体（vafast mapResponse 直出）
 */
export type ResponseData = Record<string, unknown>

/**
 * 判断 handler 响应是否应触发 webhook
 *
 * 默认与 vafast 一致：HTTP 2xx 已在中间件层过滤，此处仅确认 JSON 体为对象。
 * 需要自定义成功语义时通过 webhook({ isSuccess }) 覆盖。
 */
export function isWebhookResponseSuccess(data: ResponseData): boolean {
  return typeof data === 'object' && data !== null && !Array.isArray(data)
}

/**
 * 从 handler 响应提取 webhook 载荷（整段 JSON 业务对象）
 */
export function getWebhookResponseData(data: ResponseData): Record<string, unknown> {
  if (typeof data === 'object' && data !== null && !Array.isArray(data)) {
    return data
  }
  return {}
}

/**
 * Retry configuration
 */
export interface RetryConfig {
  /** Number of retry attempts (default: 0, no retry) */
  count?: number
  /** Delay between retries in ms (default: 1000) */
  delay?: number
  /** Exponential backoff multiplier (default: 2) */
  backoff?: number
  /** Max delay in ms (default: 30000) */
  maxDelay?: number
}


/**
 * Webhook middleware configuration
 */
export interface WebhookMiddlewareConfig {
  /** Register background delivery with the current Worker's execution context. */
  waitUntil?: (task: Promise<void>, req: Request) => void
  /** Storage adapter for subscriptions and logs */
  storage: WebhookStorage
  /** Dispatcher adapter for delivery (optional, uses local fetch when omitted) */
  dispatcher?: WebhookDispatcher
  /** Logger (optional, defaults to console) */
  logger?: WebhookLogger
  /** 
   * API path prefix to strip when generating eventKey
   * e.g., '/restfulApi' → '/restfulApi/auth/signIn' becomes 'auth.signIn'
   */
  pathPrefix?: string
  /** 
   * Source service identifier (e.g., 'auth', 'billing', 'ones')
   * Used for logging and debugging
   */
  sourceService?: string
  /** 
   * Function to extract app ID from request (for multi-tenant apps)
   * Return undefined/null for single-tenant apps
   * @default undefined (single-tenant mode, no appId required)
   */
  getAppId?: (req: Request) => string | null | undefined
  /** 
   * Function to check if response is successful (should trigger webhook)
   * @default isWebhookResponseSuccess — HTTP 2xx 已过滤，默认接受 JSON 对象体
   */
  isSuccess?: (data: ResponseData) => boolean
  /**
   * Function to extract payload data from response
   * @default getWebhookResponseData — 使用 handler 返回的整段 JSON 对象
   */
  getData?: (data: ResponseData) => Record<string, unknown>
  /** Timeout for webhook requests in ms (default: 30000) */
  timeout?: number
  /** Fields to always exclude from payload */
  sensitiveFields?: string[]
  /** Retry configuration for failed webhooks */
  retry?: RetryConfig
  /** Max concurrent webhook requests (default: 10) */
  concurrency?: number
}

// ============================================
// Default values
// ============================================

const DEFAULT_SENSITIVE_FIELDS = [
  'password',
  'token',
  'jwtToken',
  'refreshToken',
  'secret',
  'accessToken',
  'apiKey',
]

const DEFAULT_LOGGER: WebhookLogger = {
  debug: (msg, meta) => console.debug(`[Webhook] ${msg}`, meta || ''),
  info: (msg, meta) => console.info(`[Webhook] ${msg}`, meta || ''),
  warn: (msg, meta) => console.warn(`[Webhook] ${msg}`, meta || ''),
  error: (msg, meta) => console.error(`[Webhook] ${msg}`, meta || ''),
}

// ============================================
// Utility functions
// ============================================

/**
 * Generate unique event ID for idempotency
 * Format: evt_{timestamp}_{random}
 */
function generateEventId(): string {
  const timestamp = Date.now().toString(36)
  const random = bytesToHex(crypto.getRandomValues(new Uint8Array(8)))
  return `evt_${timestamp}_${random}`
}

/**
 * Get client IP from request
 */
function getClientIp(req: Request): string {
  if ('ip' in req && typeof req.ip === 'string') return req.ip || 'unknown'
  return (
    req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    req.headers.get('x-real-ip') ||
    'unknown'
  )
}

/**
 * Generate HMAC-SHA256 signature
 */
function generateSignature(payload: string, secret: string): string {
  return bytesToHex(hmac(sha256, utf8ToBytes(secret), utf8ToBytes(payload)))
}

/**
 * Generate event key from path
 */
function generateEventKey(path: string): string {
  const segments = path.split('/').filter(Boolean)
  if (segments.length === 0) return 'unknown'
  if (segments.length === 1) return segments[0]
  return `${segments[0]}.${segments.slice(1).join('.')}`
}

/**
 * Extract category from path
 */
function extractCategory(path: string): string {
  const segments = path.split('/').filter(Boolean)
  return segments[0] || 'unknown'
}

/**
 * Generate default name from path
 */
function generateName(path: string): string {
  const segments = path.split('/').filter(Boolean)
  return segments.join(' / ') || 'Unknown'
}

/**
 * Normalize webhook config (convert true to empty object)
 */
function normalizeConfig(config: WebhookConfig): WebhookConfigOptions {
  return config === true ? {} : config
}

/**
 * Get webhook event config from route
 * @param method HTTP method
 * @param path Request path (for registry lookup)
 * @param pathPrefix Optional prefix to strip when generating eventKey
 */
function getWebhookEventConfig(
  method: string,
  path: string,
  pathPrefix = '',
  request?: Request
): WebhookEventConfig | undefined {
  const registry = getRouteRegistry<{ webhook?: WebhookConfig }>(request)
  const route = request && registry.resolve
    ? registry.resolve(method, path)
    : registry.get(method, path)
  if (!route?.webhook) return undefined

  const webhookConfig = normalizeConfig(route.webhook)
  // Strip prefix for eventKey generation
  const pathForEvent = pathPrefix
    ? path.replace(new RegExp(`^${pathPrefix}`), '')
    : path

  return {
    eventKey: webhookConfig.eventKey || generateEventKey(pathForEvent),
    name: (route as { name?: string }).name || generateName(pathForEvent),
    description: (route as { description?: string }).description || '',
    category: extractCategory(pathForEvent),
    method: route.method,
    path,
    config: route.webhook,
  }
}

/**
 * Get all webhook events from routes
 * @param pathPrefix Optional prefix to strip when generating eventKey
 */
function getAllWebhookEvents(pathPrefix = '', request?: Request): WebhookEventDefinition[] {
  const webhookRoutes = getRouteRegistry(request).filter('webhook') as (RouteMeta & { webhook: WebhookConfig; parent?: { path: string; name?: string; description?: string } })[]

  return webhookRoutes.map((route) => {
    const webhookConfig = normalizeConfig(route.webhook)
    const fullPath = route.path
    // Strip prefix for eventKey generation
    const pathForEvent = pathPrefix
      ? fullPath.replace(new RegExp(`^${pathPrefix}`), '')
      : fullPath

    return {
      eventKey: webhookConfig.eventKey || generateEventKey(pathForEvent),
      name: route.name || generateName(pathForEvent),
      description: route.description || '',
      category: extractCategory(pathForEvent),
      categoryName: route.parent?.name, // 使用父级路由的 name 作为分类中文名
      method: route.method,
      path: fullPath,
    }
  })
}

/** Webhook 分类定义 */
export interface WebhookCategoryDefinition {
  category: string
  name?: string
}

/**
 * Get all webhook event categories with names
 * @param pathPrefix Optional prefix to strip when generating eventKey
 */
function getWebhookCategories(pathPrefix = '', request?: Request): WebhookCategoryDefinition[] {
  const events = getAllWebhookEvents(pathPrefix, request)

  // 按分类聚合，取第一个事件的 categoryName
  const categoryMap = new Map<string, string | undefined>()
  for (const event of events) {
    if (!categoryMap.has(event.category)) {
      categoryMap.set(event.category, event.categoryName)
    }
  }

  return Array.from(categoryMap.entries())
    .map(([category, name]) => ({ category, name }))
    .sort((a, b) => a.category.localeCompare(b.category))
}

/**
 * Get webhook events by category
 * @param category Category name
 * @param pathPrefix Optional prefix to strip when generating eventKey
 */
function getWebhookEventsByCategory(category: string, pathPrefix = '', request?: Request): WebhookEventDefinition[] {
  return getAllWebhookEvents(pathPrefix, request).filter((e) => e.category === category)
}

/**
 * Process payload fields
 */
function processFields(
  data: Record<string, unknown>,
  config: WebhookConfig,
  req: Request,
  sensitiveFields: string[]
): Record<string, unknown> {
  const opts = normalizeConfig(config)
  let result: Record<string, unknown> = { ...data }

  // 1. Always filter sensitive fields
  for (const field of sensitiveFields) {
    delete result[field]
  }

  // 2. Handle include (whitelist)
  if (opts.include && opts.include.length > 0) {
    const newResult: Record<string, unknown> = {}
    for (const field of opts.include) {
      if (field in result) {
        newResult[field] = result[field]
      }
    }
    result = newResult
  }

  // 3. Handle exclude (blacklist)
  if (opts.exclude && opts.exclude.length > 0) {
    for (const field of opts.exclude) {
      delete result[field]
    }
  }

  // 4. Custom transform
  if (opts.transform) {
    result = opts.transform(result, req)
  }

  // 5. Add common fields
  return {
    ...result,
    clientIp: getClientIp(req),
    userAgent: req.headers.get('user-agent') || 'unknown',
    timestamp: new Date().toISOString(),
  }
}

/**
 * Check trigger condition
 */
function checkCondition(
  data: Record<string, unknown>,
  config: WebhookConfig
): boolean {
  const opts = normalizeConfig(config)
  if (opts.condition) {
    return opts.condition(data)
  }
  return true
}

// ============================================
// Core functions
// ============================================

/**
 * Sleep utility
 */
function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/**
 * Semaphore for concurrency control
 */
class Semaphore {
  private permits: number
  private waiting: (() => void)[] = []

  constructor(permits: number) {
    this.permits = permits
  }

  async acquire(): Promise<void> {
    if (this.permits > 0) {
      this.permits--
      return
    }
    await new Promise<void>((resolve) => this.waiting.push(resolve))
  }

  release(): void {
    const next = this.waiting.shift()
    if (next) {
      next()
    } else {
      this.permits++
    }
  }
}

/**
 * Send a single HTTP request to webhook endpoint
 */
async function sendRequest(
  url: string,
  bodyString: string,
  headers: Record<string, string>,
  timeout: number
): Promise<{ ok: boolean; statusCode: number | null; error: string | null }> {
  try {
    const response = await fetch(url, {
      method: 'POST',
      headers,
      body: bodyString,
      signal: AbortSignal.timeout(timeout),
    })
    return {
      ok: response.ok,
      statusCode: response.status,
      error: response.ok ? null : `HTTP ${response.status}`,
    }
  } catch (err) {
    return {
      ok: false,
      statusCode: null,
      error: err instanceof Error ? err.message : String(err),
    }
  }
}

/**
 * Send webhook with retry support
 */
async function sendWebhook(
  subscription: WebhookSubscription,
  appId: string | undefined,
  eventKey: string,
  data: Record<string, unknown>,
  storage: WebhookStorage,
  logger: WebhookLogger,
  timeout: number,
  retry?: RetryConfig,
  dispatcher?: WebhookDispatcher,
): Promise<void> {
  const startTime = Date.now()
  const timestamp = new Date().toISOString()
  const eventId = generateEventId()

  const payload: Record<string, unknown> = {
    eventId,
    eventType: eventKey.split('.')[0],
    eventKey,
    timestamp,
    data,
  }
  if (appId) payload.appId = appId

  const bodyString = JSON.stringify(payload)
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Webhook-Event': eventKey,
    'X-Webhook-Event-Id': eventId,
    'X-Webhook-Timestamp': timestamp,
  }

  if (subscription.secret) {
    headers['X-Webhook-Signature'] = generateSignature(bodyString, subscription.secret)
  }

  // Retry config
  const maxAttempts = (retry?.count ?? 0) + 1
  const baseDelay = retry?.delay ?? 1000
  const backoff = retry?.backoff ?? 2
  const maxDelay = retry?.maxDelay ?? 30000

  let status: 'success' | 'failed' = 'failed'
  let statusCode: number | null = null
  let errorMsg: string | null = null
  let attempts = 0
  let logPayload: Record<string, unknown> = payload

  // Try with retries
  for (let i = 0; i < maxAttempts; i++) {
    attempts = i + 1

    if (dispatcher) {
      const result = await dispatcher.dispatch({
        subscription,
        appId,
        eventKey,
        eventId,
        data,
      })
      logPayload = result.payload
      if (result.success) {
        status = 'success'
        statusCode = result.statusCode
        errorMsg = null
        break
      }
      statusCode = result.statusCode
      errorMsg = result.error
    }
    else {
      const result = await sendRequest(subscription.endpointUrl, bodyString, headers, timeout)
      if (result.ok) {
        status = 'success'
        statusCode = result.statusCode
        errorMsg = null
        break
      }
      statusCode = result.statusCode
      errorMsg = result.error
    }

    // Don't wait after last attempt
    if (i < maxAttempts - 1) {
      const delay = Math.min(baseDelay * Math.pow(backoff, i), maxDelay)
      logger.debug('Webhook failed, retrying...', {
        attempt: attempts,
        maxAttempts,
        delay,
        error: errorMsg,
      })
      await sleep(delay)
    }
  }

  const duration = Date.now() - startTime

  // Log result
  try {
    await storage.saveLog({
      eventId,
      appId,
      webhookId: subscription.id,
      eventKey,
      endpointUrl: subscription.endpointUrl,
      payload: logPayload,
      status,
      statusCode,
      error: errorMsg,
      duration,
      createdAt: new Date(),
      attempt: attempts,
    })
  } catch (logErr) {
    logger.error('Failed to save webhook log', { error: logErr })
  }

  if (status === 'failed') {
    logger.warn('Webhook delivery failed', {
      eventKey,
      endpointUrl: subscription.endpointUrl,
      error: errorMsg,
      attempts,
      duration,
    })
  } else {
    logger.debug('Webhook delivered successfully', {
      eventKey,
      endpointUrl: subscription.endpointUrl,
      statusCode,
      attempts,
      duration,
    })
  }
}

/**
 * Dispatch options
 */
interface DispatchOptions {
  storage: WebhookStorage
  dispatcher?: WebhookDispatcher
  logger: WebhookLogger
  timeout: number
  retry?: RetryConfig
  concurrency?: number
}

/**
 * Dispatch webhook event to all subscribers with concurrency control
 */
async function dispatchEvent(
  appId: string | undefined,
  eventKey: string,
  data: Record<string, unknown>,
  options: DispatchOptions
): Promise<void> {
  const { storage, dispatcher, logger, timeout, retry, concurrency = 10 } = options

  try {
    const subscriptions = await storage.findSubscriptions(appId, eventKey)

    if (subscriptions.length === 0) return

    logger.info('Dispatching webhook event', {
      appId,
      eventKey,
      count: subscriptions.length,
    })

    // Use semaphore for concurrency control
    const semaphore = new Semaphore(concurrency)

    await Promise.all(
      subscriptions.map(async (sub) => {
        await semaphore.acquire()
        try {
          await sendWebhook(sub, appId, eventKey, data, storage, logger, timeout, retry, dispatcher)
        } finally {
          semaphore.release()
        }
      })
    )
  } catch (err) {
    logger.error('Webhook dispatch failed', { error: err })
  }
}

// ============================================
// Middleware
// ============================================

/**
 * Create webhook dispatch middleware
 *
 * @example
 * ```typescript
 * import { webhook } from '@vafast/webhook'
 *
 * const webhookMiddleware = webhook({
 *   storage: myStorageAdapter,
 *   pathPrefix: '/restfulApi',
 * })
 *
 * server.use(webhookMiddleware)
 * ```
 */
export function webhook(config: WebhookMiddlewareConfig) {
  const {
    storage,
    dispatcher,
    logger = DEFAULT_LOGGER,
    pathPrefix = '',
    timeout = 30000,
    sensitiveFields = DEFAULT_SENSITIVE_FIELDS,
    retry,
    concurrency = 10,
    // Flexible options
    getAppId = config.getAppId, // undefined = single-tenant mode (no appId)
    isSuccess = config.isSuccess ?? isWebhookResponseSuccess,
    getData = config.getData ?? getWebhookResponseData,
  } = config

  // Pre-create dispatch options
  const dispatchOptions: DispatchOptions = { storage, dispatcher, logger, timeout, retry, concurrency }

  return defineMiddleware(async (req, next) => {
    const response = await next()

    // Only process successful JSON responses
    if (!response.ok) return response

    const contentType = response.headers.get('content-type')
    if (!contentType?.includes('application/json')) return response

    // Get app ID (undefined for single-tenant apps)
    const appId = getAppId ? getAppId(req) ?? undefined : undefined

    // Get request path
    const url = new URL(req.url)
    const path = url.pathname

    // Get event config from route registry (pathPrefix used for eventKey generation)
    const eventConfig = getWebhookEventConfig(req.method, path, pathPrefix, req)
    if (!eventConfig) return response

    try {
      // Clone response to read body
      const clonedResponse = response.clone()
      const responseData = (await clonedResponse.json()) as ResponseData

      // Check if response is successful using custom function
      if (!isSuccess(responseData)) return response

      // Extract payload data using custom function
      const rawData = getData(responseData)

      // Check trigger condition
      if (!checkCondition(rawData, eventConfig.config)) return response

      // Process payload
      const payload = processFields(rawData, eventConfig.config, req, sensitiveFields)

      const dispatch = () => dispatchEvent(appId, eventConfig.eventKey, payload, dispatchOptions)
      if (config.waitUntil) config.waitUntil(dispatch(), req)
      else if (typeof setImmediate === 'function') setImmediate(dispatch)
      else await dispatch()
    } catch {
      // Parse error doesn't affect response
    }

    return response
  })
}

/**
 * Manually dispatch webhook (for redirect scenarios like OAuth)
 *
 * @example
 * ```typescript
 * import { dispatchWebhook } from '@vafast/webhook'
 *
 * // In OAuth callback handler
 * dispatchWebhook(storage, logger, {
 *   appId,
 *   eventKey: 'auth.oauth',
 *   data: { userId, provider },
 *   req,
 * })
 * ```
 */
export function dispatchWebhook(
  storage: WebhookStorage,
  logger: WebhookLogger,
  options: {
    appId?: string  // Optional for single-tenant apps
    eventKey: string
    data: Record<string, unknown>
    req: Request
    waitUntil?: WebhookMiddlewareConfig["waitUntil"]
    timeout?: number
    retry?: RetryConfig
    concurrency?: number
    dispatcher?: WebhookDispatcher
  }
): void {
  const { appId, eventKey, data, req, timeout = 30000, retry, concurrency = 10, dispatcher } = options

  const payload = {
    ...data,
    clientIp: getClientIp(req),
    userAgent: req.headers.get('user-agent') || 'unknown',
    timestamp: new Date().toISOString(),
  }

  const dispatchOptions: DispatchOptions = { storage, dispatcher, logger, timeout, retry, concurrency }

  const dispatch = () => dispatchEvent(appId, eventKey, payload, dispatchOptions)
  if (options.waitUntil) options.waitUntil(dispatch(), req)
  else if (typeof setImmediate === 'function') setImmediate(dispatch)
  else void dispatch()
}

// ============================================
// Simple Storage Adapter
// ============================================

/**
 * Webhook configuration item
 */
export interface WebhookConfigItem {
  /** Event key pattern (e.g., 'auth.signIn' or 'auth.*' for wildcard) */
  eventKey: string
  /** Webhook endpoint URL */
  url: string
  /** Any custom fields (secret, appId, name, headers, etc.) */
  [key: string]: unknown
}

/**
 * Extended storage with direct access to data
 */
export interface SimpleStorage extends WebhookStorage {
  /** Direct access to subscriptions array */
  subscriptions: WebhookSubscription[]
  /** Direct access to logs array */
  logs: WebhookLog[]
  /** Add a subscription dynamically */
  add: (config: WebhookConfigItem) => string
  /** Clear all logs */
  clearLogs: () => void
}

/**
 * Define webhooks with a simple configuration (no database needed)
 * 
 * @example
 * ```typescript
 * const storage = defineWebhooks([
 *   { eventKey: 'auth.signIn', url: 'https://api.example.com/webhook' },
 *   { eventKey: 'users.*', url: 'https://crm.example.com/hook', secret: 'xxx' },
 * ])
 * 
 * // Dynamic add
 * storage.add({ eventKey: 'order.created', url: 'https://...' })
 * 
 * // Check logs (for testing)
 * console.log(storage.logs)
 * 
 * server.use(webhook({ storage }))
 * ```
 */
export function defineWebhooks(initialConfigs: WebhookConfigItem[] = []): SimpleStorage {
  let idCounter = 0

  const subscriptions: WebhookSubscription[] = initialConfigs.map((c) => {
    const { eventKey, url, ...rest } = c
    return {
      ...rest, // Preserve custom fields
      id: `ws_${++idCounter}`,
      eventKey,
      endpointUrl: url,
      status: 'enabled' as const,
    }
  })

  const logs: WebhookLog[] = []

  return {
    subscriptions,
    logs,

    add(config) {
      const { eventKey, url, ...rest } = config
      const id = `ws_${++idCounter}`
      subscriptions.push({
        ...rest, // Preserve custom fields
        id,
        eventKey,
        endpointUrl: url,
        status: 'enabled',
      })
      return id
    },

    clearLogs() {
      logs.length = 0
    },

    async findSubscriptions(appId, eventKey) {
      return subscriptions.filter((s) => {
        if (s.status !== 'enabled') return false
        // Match event key (support wildcard)
        const matches = s.eventKey === eventKey ||
          (s.eventKey.endsWith('.*') && eventKey.startsWith(s.eventKey.slice(0, -2) + '.'))
        if (!matches) return false
        // Match appId (if specified)
        if (appId !== undefined && s.appId !== undefined && s.appId !== appId) return false
        return true
      })
    },

    async saveLog(log) {
      logs.push(log)
    },
  }
}

// ============================================
// MongoDB Storage Factory
// ============================================

/**
 * MongoDB collection interface (compatible with mongodb driver)
 */
export interface MongoCollection {
  find(filter: Record<string, unknown>): {
    toArray(): Promise<Array<Record<string, unknown>>>
  }
  insertOne(doc: Record<string, unknown>): Promise<unknown>
}

/**
 * Collection getter function type
 */
export type CollectionGetter = (name: string) => MongoCollection

/**
 * MongoDB storage options
 */
export interface MongoDBStorageOptions {
  /** Function to get MongoDB collection by name */
  collection: CollectionGetter
  /** Source service identifier (e.g., 'auth', 'billing', 'ones') */
  sourceService: string
  /** Webhooks collection name (default: 'webhooks') */
  webhooksCollection?: string
  /** Webhook logs collection name (default: 'webhookLogs') */
  logsCollection?: string
}

/**
 * Create a MongoDB-based webhook storage adapter
 * 
 * @example
 * ```typescript
 * import { createWebhookStorage, webhook } from '@vafast/webhook'
 * import { collection } from '~/utils/webhookDb'
 * 
 * const storage = createWebhookStorage({
 *   collection,
 *   sourceService: 'auth',
 * })
 * 
 * export const webhookMiddleware = webhook({
 *   storage,
 *   pathPrefix: '/restfulApi',
 * })
 * ```
 */
export function createWebhookStorage(options: MongoDBStorageOptions): WebhookStorage {
  const {
    collection,
    sourceService,
    webhooksCollection = 'webhooks',
    logsCollection = 'webhookLogs',
  } = options

  return {
    async findSubscriptions(appId: string | undefined, eventKey: string) {
      const filter: Record<string, unknown> = {
        eventKey,
        status: 'enabled',
        sourceService,  // 按来源服务过滤
      }
      if (appId) {
        filter.appId = appId
      }

      const docs = await collection(webhooksCollection).find(filter).toArray()

      return docs.map((doc) => ({
        id: String((doc._id as { toHexString?: () => string })?.toHexString?.() ?? doc._id),
        appId: doc.appId as string | undefined,
        eventKey: doc.eventKey as string,
        endpointUrl: doc.endpointUrl as string,
        secret: doc.webhookSecret as string | undefined,
        status: doc.status as 'enabled' | 'disabled',
        sourceService: doc.sourceService as string | undefined,
        name: doc.name as string | undefined,
        type: doc.type as string | undefined,
      }))
    },

    async saveLog(log: WebhookLog) {
      const nowTime = new Date()
      await collection(logsCollection).insertOne({
        sourceService,  // 记录来源服务
        eventId: log.eventId,
        appId: log.appId,
        webhookId: log.webhookId,
        eventKey: log.eventKey,
        endpointUrl: log.endpointUrl,
        body: log.payload,
        status: log.status,
        statusCode: log.statusCode,
        error: log.error,
        duration: log.duration,
        attempt: log.attempt,
        createAt: log.createdAt,
        updateAt: nowTime,
      })
    },
  }
}

// ============================================
// HTTP Storage Factory
// ============================================

/**
 * HTTP storage options
 */
export interface HttpStorageOptions {
  /** Base URL of the webhook API (e.g., 'http://localhost:9002/onesRestfulApi') */
  baseUrl: string
  /** Source service identifier (e.g., 'auth', 'billing', 'log') */
  sourceService: string
  /** API Key ID for authentication */
  apiKeyId: string
  /** API Key Secret for authentication */
  apiKeySecret: string
  /** Request timeout in ms (default: 5000) */
  timeout?: number
}

/**
 * Create an HTTP-based webhook storage adapter
 * 
 * Uses webhook-server's internal API to query subscriptions and save logs.
 * This allows services to not directly connect to the webhook database.
 * 
 * @example
 * ```typescript
 * import { createHttpStorage, webhook } from '@vafast/webhook'
 * 
 * const storage = createHttpStorage({
 *   baseUrl: 'http://localhost:9006/webhookRestfulApi',
 *   sourceService: 'auth',
 *   apiKeyId: process.env.AUTH_SERVICE_API_KEY_ID,
 *   apiKeySecret: process.env.AUTH_SERVICE_API_KEY_SECRET,
 * })
 * 
 * export const webhookMiddleware = webhook({
 *   storage,
 *   pathPrefix: '/restfulApi',
 * })
 * ```
 */
export function createHttpStorage(options: HttpStorageOptions): WebhookStorage {
  const {
    baseUrl,
    sourceService,
    apiKeyId,
    apiKeySecret,
    timeout = 5000,
  } = options

  const headers = {
    'Content-Type': 'application/json',
    'Authorization': `Bearer ${apiKeyId}:${apiKeySecret}`,
  }

  return {
    async findSubscriptions(appId: string | undefined, eventKey: string) {
      try {
        const response = await fetch(`${baseUrl}/internal/findSubscriptions`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ appId, eventKey, sourceService }),
          signal: AbortSignal.timeout(timeout),
        })

        if (!response.ok) {
          console.error(`[Webhook] findSubscriptions failed: ${response.status}`)
          return []
        }

        const result = await response.json()

        if (!Array.isArray(result)) {
          console.error('[Webhook] findSubscriptions unexpected response shape')
          return []
        }

        return result
      } catch (err) {
        console.error('[Webhook] findSubscriptions error:', err)
        return []
      }
    },

    async saveLog(log: WebhookLog) {
      try {
        await fetch(`${baseUrl}/internal/saveLog`, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            sourceService,
            eventId: log.eventId,
            appId: log.appId,
            webhookId: log.webhookId,
            eventKey: log.eventKey,
            endpointUrl: log.endpointUrl,
            body: log.payload,
            status: log.status,
            statusCode: log.statusCode,
            error: log.error,
            duration: log.duration,
            attempt: log.attempt,
          }),
          signal: AbortSignal.timeout(timeout),
        })
      } catch (err) {
        console.error('[Webhook] saveLog error:', err)
      }
    },
  }
}

// ============================================
// Exports
// ============================================

export default webhook

// Re-export utility functions
export {
  getWebhookEventConfig,
  getAllWebhookEvents,
  getWebhookCategories,
  getWebhookEventsByCategory,
  generateEventKey,
  generateEventId,
  extractCategory,
  generateName,
  generateSignature,
  getClientIp,
  DEFAULT_SENSITIVE_FIELDS,
}
