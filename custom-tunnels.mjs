import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { StringDecoder } from 'node:string_decoder'
import { stripVTControlCharacters } from 'node:util'
import { boundedLine, redactSensitive } from './host-output.mjs'

const customTunnelIdPattern = /^[a-z0-9][a-z0-9-]{1,58}[a-z0-9](?:\.[a-z0-9]{1,32})?$/
const customLabelControlPattern = /[\p{Cc}]/u
const DEFAULT_ORCA_RPC_PORT = 6768
const MAX_CUSTOM_TUNNELS = 20
const DEFAULT_BACKOFF_MS = [3000, 10000, 30000, 60000]
const DEFAULT_MAX_CONSECUTIVE_RESTARTS = 5
const DEFAULT_LIVENESS_INTERVAL_MS = 60000
const DEFAULT_ZOMBIE_GRACE_MS = 30000
const DEFAULT_STABLE_RESET_MS = 300000
const DEFAULT_HEALTH_TIMEOUT_MS = 3000
const DEFAULT_START_TIMEOUT_MS = 45000

const SIGN_IN_MESSAGE =
  '需要先在当前电脑登录微软账号，才能开启通道（仅电脑需要登录）。'

export function defaultStoreDir({ env = process.env, platform = process.platform, home = homedir() } = {}) {
  if (platform === 'win32') {
    const raw = typeof env.LOCALAPPDATA === 'string' ? env.LOCALAPPDATA.trim().replace(/^"+|"+$/g, '').trim() : ''
    if (raw && /^[a-zA-Z]:[\\/]/.test(raw) && !/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(raw)) {
      return join(raw, 'orca-devtunnel-plugin')
    }
    return join(home, '.orca-devtunnel-plugin')
  }
  return join(home, '.config', 'orca-devtunnel-plugin')
}

export function defaultStorePath(opts = {}) {
  return join(defaultStoreDir(opts), 'custom-tunnels.json')
}

export function tunnelBaseName(tunnelId) {
  return String(tunnelId ?? '').trim().toLowerCase().split('.')[0]
}

export function validateCustomTunnelId(raw) {
  const value = typeof raw === 'string' ? raw.trim() : ''
  if (!customTunnelIdPattern.test(value)) {
    throw new Error(
      '通道名称或 ID 无效：仅支持小写字母、数字、连字符及可选区域后缀（如 my-service 或 my-service.asse），且不能以连字符开头或结尾。'
    )
  }
  return value
}

export function validateCustomPort(raw) {
  let num
  if (typeof raw === 'number') {
    num = raw
  } else if (typeof raw === 'string' && /^[1-9]\d{0,4}$/.test(raw.trim())) {
    num = Number(raw.trim())
  } else {
    throw new Error('本地端口无效：请输入 1024 至 65535 之间的整数端口。')
  }
  if (!Number.isInteger(num) || num < 1024 || num > 65535) {
    throw new Error('本地端口无效：请输入 1024 至 65535 之间的整数端口。')
  }
  return num
}

export function validateLocalHealthUrl(raw, expectedPort) {
  if (raw === undefined || raw === null || (typeof raw === 'string' && raw.trim() === '')) {
    return null
  }
  if (typeof raw !== 'string') {
    throw new Error('本地健康检查地址无效：必须为 http://127.0.0.1:<端口>/... 或 http://localhost:<端口>/...。')
  }
  const text = raw.trim()
  if (text.length > 512 || customLabelControlPattern.test(text)) {
    throw new Error('本地健康检查地址无效或过长。')
  }
  let parsed
  try {
    parsed = new URL(text)
  } catch {
    throw new Error('本地健康检查地址格式无效，请填写完整的 http://127.0.0.1:<端口>/... 地址。')
  }
  if (parsed.protocol !== 'http:') {
    throw new Error('本地健康检查地址仅支持 http:// 本机回环协议。')
  }
  if (parsed.username || parsed.password) {
    throw new Error('本地健康检查地址不能包含账号或密码信息。')
  }
  const host = parsed.hostname.toLowerCase()
  if (host !== '127.0.0.1' && host !== 'localhost') {
    throw new Error('为防止跨主机访问，健康检查地址仅允许 127.0.0.1 或 localhost。')
  }
  if (!parsed.port || parsed.port !== String(expectedPort)) {
    throw new Error(`健康检查地址的端口必须与本通道本地端口（${expectedPort}）一致。`)
  }
  return `${parsed.protocol}//${host}:${parsed.port}${parsed.pathname}${parsed.search}`
}

export function validateCustomTunnelConfig(
  input,
  { blockedPorts = new Set([DEFAULT_ORCA_RPC_PORT]), primaryNames = new Set() } = {}
) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('通道配置格式无效。')
  }
  const label = typeof input.label === 'string' ? input.label.trim() : ''
  if (!label || label.length > 60 || customLabelControlPattern.test(label)) {
    throw new Error('显示名称无效：请输入 1 至 60 个字符的名称。')
  }
  const tunnelId = validateCustomTunnelId(input.tunnelId)
  const baseName = tunnelBaseName(tunnelId)
  for (const reserved of primaryNames) {
    const clean = tunnelBaseName(reserved)
    if (clean && clean === baseName) {
      throw new Error('通道名称不能与「手机远程连接」主通道冲突，请使用其他名称。')
    }
  }
  const port = validateCustomPort(input.port)
  const accessMode = input.accessMode === undefined ? 'private' : input.accessMode
  if (accessMode !== 'private' && accessMode !== 'anonymous') {
    throw new Error('访问权限无效：仅支持 private（仅本人）或 anonymous（匿名访问）。')
  }
  if (accessMode === 'anonymous' && (port === DEFAULT_ORCA_RPC_PORT || blockedPorts.has(port))) {
    throw new Error(
      `安全限制：禁止对 Orca 本地服务端口（${port}）开启匿名访问，请使用私有模式或更换其他本地服务端口。`
    )
  }
  const healthUrl = validateLocalHealthUrl(input.healthUrl, port)
  const autoRestart = input.autoRestart === undefined ? true : Boolean(input.autoRestart)
  const autoStart = Boolean(input.autoStart)
  const id =
    typeof input.id === 'string' && /^[a-zA-Z0-9_-]{1,64}$/.test(input.id.trim())
      ? input.id.trim()
      : randomUUID()

  return {
    id,
    label,
    tunnelId,
    port,
    accessMode,
    healthUrl,
    autoRestart,
    autoStart
  }
}

export function loadCustomTunnels(filePath, validationCtx = {}) {
  if (!filePath || !existsSync(filePath)) {
    return { tunnels: [], warning: null }
  }
  let parsed
  try {
    parsed = JSON.parse(readFileSync(filePath, 'utf8'))
  } catch {
    return {
      tunnels: [],
      warning: '本地附加通道配置文件无法解析，已以空列表加载。重新保存配置将自动修复。'
    }
  }
  const rawList = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === 'object' && Array.isArray(parsed.tunnels)
      ? parsed.tunnels
      : null
  if (!rawList) {
    return {
      tunnels: [],
      warning: '本地附加通道配置文件格式异常，已以空列表加载。'
    }
  }
  const tunnels = []
  const seenIds = new Set()
  const seenNames = new Set()
  let dropped = 0
  for (const item of rawList) {
    if (tunnels.length >= MAX_CUSTOM_TUNNELS) {
      dropped++
      continue
    }
    try {
      const clean = validateCustomTunnelConfig(item, validationCtx)
      const base = tunnelBaseName(clean.tunnelId)
      if (seenIds.has(clean.id) || seenNames.has(base)) {
        dropped++
        continue
      }
      seenIds.add(clean.id)
      seenNames.add(base)
      tunnels.push(clean)
    } catch {
      dropped++
    }
  }
  return {
    tunnels,
    warning:
      dropped > 0
        ? `检测到 ${dropped} 条格式无效或不符合安全规则的本地附加通道配置，已自动忽略。`
        : null
  }
}

export function writeJsonAtomic(filePath, data) {
  const dir = dirname(filePath)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const tmpPath = `${filePath}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`
  const payload = `${JSON.stringify(data, null, 2)}\n`
  try {
    writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600 })
    renameSync(tmpPath, filePath)
  } catch (error) {
    try {
      if (existsSync(tmpPath)) {
        unlinkSync(tmpPath)
      }
    } catch {
      // Best-effort cleanup of temp file.
    }
    throw error
  }
}

export function saveCustomTunnels(filePath, tunnels) {
  writeJsonAtomic(filePath, { version: 1, tunnels })
}

export function isHostTokenRefreshFailure(text) {
  const line = stripVTControlCharacters(String(text ?? ''))
  return /Refreshed tunnel access token is not valid|Error connecting host tunnel session|Tunnel service response status code:\s*Unauthorized|\bNot authorized\s*Unauthorized\b/i.test(
    line
  )
}

export function isAuthExpiryOutput(text) {
  const line = stripVTControlCharacters(String(text ?? ''))
  return /\bnot (?:logged|signed) in\b|\bplease (?:log|sign) in\b|\bAADSTS\d*\b|\bre-?authenticate\b|\b(?:token|login|session) (?:has )?expired\b/i.test(
    line
  )
}

export function extractHostConnections(info) {
  if (!info || typeof info !== 'object' || Array.isArray(info)) {
    return null
  }
  for (const candidate of [
    info.hostConnections,
    info.hostConnectionsCount,
    info.hostConnectionCount,
    info.status?.hostConnectionCount,
    info.status?.hostConnectionsCount,
    info.status?.hostConnections
  ]) {
    if (typeof candidate === 'number' && Number.isInteger(candidate) && candidate >= 0) {
      return candidate
    }
  }
  if (typeof info.status === 'string') {
    const match = /(\d+)\s+host\s+connection/i.exec(info.status)
    if (match) {
      return Number(match[1])
    }
  }
  return null
}

function isAnonymousConnectEntry(entry) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry) || entry.isDeny === true) {
    return false
  }
  const type = typeof entry.type === 'string' ? entry.type.trim().toLowerCase() : ''
  if (type !== 'anonymous') {
    return false
  }
  if (!Array.isArray(entry.scopes) || entry.scopes.length !== 1) {
    return false
  }
  return typeof entry.scopes[0] === 'string' && entry.scopes[0].trim().toLowerCase() === 'connect'
}

function checkAnonymousModeEntries(entries, scopeLabel) {
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      return `${scopeLabel}的访问控制规则格式异常，为安全起见拒绝使用。`
    }
    const type = typeof entry.type === 'string' ? entry.type.trim().toLowerCase() : ''
    if (!type) {
      return `${scopeLabel}存在未知访问控制规则，为安全起见拒绝使用。`
    }
    if (entry.isDeny === true) {
      continue
    }
    if (type === 'anonymous') {
      if (!isAnonymousConnectEntry(entry)) {
        return `${scopeLabel}的匿名规则权限超出 connect 范围，为安全起见拒绝使用。`
      }
      continue
    }
    return `${scopeLabel}包含非预期的额外访问授权，为安全起见拒绝使用。`
  }
  return null
}

export function verifyAnonymousModeAcl(info) {
  if (!info || typeof info !== 'object' || Array.isArray(info)) {
    return '无法读取通道访问控制信息，为安全起见拒绝使用。'
  }
  if (!Array.isArray(info.accessControl)) {
    return '无法确认通道访问控制列表，为安全起见拒绝使用。请更新 Dev Tunnels 工具。'
  }
  const tunnelError = checkAnonymousModeEntries(info.accessControl, '该通道')
  if (tunnelError) {
    return tunnelError
  }
  if (info.ports !== undefined) {
    if (!Array.isArray(info.ports)) {
      return '无法确认通道端口配置，为安全起见拒绝使用。'
    }
    for (const entry of info.ports) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        return '通道端口配置格式异常，为安全起见拒绝使用。'
      }
      if (entry.accessControl === undefined || entry.accessControl === null) {
        continue
      }
      if (!Array.isArray(entry.accessControl)) {
        return '无法确认通道端口访问控制列表，为安全起见拒绝使用。'
      }
      const num = Number(entry.portNumber)
      const label = Number.isInteger(num) && num >= 1 && num <= 65535 ? `端口 ${num}` : '通道端口'
      const portError = checkAnonymousModeEntries(entry.accessControl, label)
      if (portError) {
        return portError
      }
    }
  }
  return null
}

export function verifyAnonymousPortShow(raw, expectedPort, parseCliJson) {
  let portInfo
  try {
    const parsed = parseCliJson(raw)
    portInfo =
      parsed?.port && typeof parsed.port === 'object' && !Array.isArray(parsed.port)
        ? parsed.port
        : parsed
  } catch {
    return { error: '无法读取通道端口安全信息，为安全起见拒绝使用。' }
  }
  if (!portInfo || typeof portInfo !== 'object' || Array.isArray(portInfo)) {
    return { error: '无法读取通道端口安全信息，为安全起见拒绝使用。' }
  }
  const targetPort = Number(expectedPort)
  const actualPort = Number(portInfo.portNumber)
  if (!Number.isInteger(targetPort) || !Number.isInteger(actualPort) || actualPort !== targetPort) {
    return { error: '无法核对通道端口编号，为安全起见拒绝使用。' }
  }
  const proto =
    typeof portInfo.protocol === 'string' ? portInfo.protocol.trim().toLowerCase() : ''
  if (proto !== 'http') {
    return { error: `该通道端口 ${targetPort} 的协议不符合安全要求（须为 http），拒绝启动。` }
  }
  if (!Array.isArray(portInfo.accessControl)) {
    return { error: '无法确认通道端口访问控制列表，为安全起见拒绝使用。' }
  }
  const err = checkAnonymousModeEntries(portInfo.accessControl, `端口 ${targetPort}`)
  if (err) {
    return { error: err }
  }
  return {
    portInfo,
    hasAnonymousConnect: portInfo.accessControl.some(isAnonymousConnectEntry)
  }
}

export function hasTunnelAnonymousConnect(info) {
  return Array.isArray(info?.accessControl) && info.accessControl.some(isAnonymousConnectEntry)
}

function probeSingleAddress(address, port, path, hostHeader, timeoutMs) {
  return new Promise((resolve) => {
    let settled = false
    const done = (result) => {
      if (!settled) {
        settled = true
        resolve(result)
      }
    }
    const req = http.request(
      {
        hostname: address,
        port,
        path,
        method: 'GET',
        timeout: timeoutMs,
        headers: {
          Host: hostHeader,
          Connection: 'close'
        }
      },
      (res) => {
        const code = res.statusCode ?? 0
        res.resume()
        res.destroy()
        done({
          ok: true,
          status: code >= 200 && code < 400 ? 'healthy' : 'unhealthy',
          httpStatus: code,
          checkedAt: Date.now()
        })
      }
    )
    req.on('timeout', () => {
      req.destroy()
      done({ ok: false, status: 'unreachable', httpStatus: null, checkedAt: Date.now() })
    })
    req.on('error', () => {
      done({ ok: false, status: 'unreachable', httpStatus: null, checkedAt: Date.now() })
    })
    req.end()
  })
}

export async function probeLocalHealth(healthUrl, expectedPort, { timeoutMs = DEFAULT_HEALTH_TIMEOUT_MS } = {}) {
  const cleanUrl = validateLocalHealthUrl(healthUrl, expectedPort)
  if (!cleanUrl) {
    return null
  }
  const parsed = new URL(cleanUrl)
  const path = `${parsed.pathname || '/'}${parsed.search || ''}`
  const hostHeader = parsed.host
  const port = Number(expectedPort)
  // ponytail: connect directly to loopback IP to eliminate DNS rebinding and never follow redirects
  const v4 = await probeSingleAddress('127.0.0.1', port, path, hostHeader, timeoutMs)
  if (v4.ok || parsed.hostname.toLowerCase() !== 'localhost') {
    return { status: v4.status, httpStatus: v4.httpStatus, checkedAt: v4.checkedAt }
  }
  const v6 = await probeSingleAddress('::1', port, path, hostHeader, timeoutMs)
  return { status: v6.status, httpStatus: v6.httpStatus, checkedAt: v6.checkedAt }
}

function extractPortUri(info, expectedPort) {
  if (!Array.isArray(info?.ports)) {
    return null
  }
  const match = info.ports.find((entry) => Number(entry?.portNumber) === Number(expectedPort))
  if (typeof match?.portUri !== 'string') {
    return null
  }
  const clean = match.portUri.trim().replace(/\/+$/, '')
  return /^https:\/\/[a-z0-9][a-z0-9-]{0,55}-[1-9]\d{0,4}\.[a-z0-9]{1,32}\.devtunnels\.ms$/i.test(clean)
    ? clean
    : null
}

export function createCustomTunnelManager({
  storePath = defaultStorePath(),
  run,
  launch,
  killPid,
  probeHealth = probeLocalHealth,
  getOrcaPorts = async () => new Set([DEFAULT_ORCA_RPC_PORT]),
  getPrimaryTunnelNames = () => new Set(),
  helpers,
  onChange = () => {},
  backoffMs = DEFAULT_BACKOFF_MS,
  maxConsecutiveRestarts = DEFAULT_MAX_CONSECUTIVE_RESTARTS,
  livenessIntervalMs = DEFAULT_LIVENESS_INTERVAL_MS,
  zombieGraceMs = DEFAULT_ZOMBIE_GRACE_MS,
  stableResetMs = DEFAULT_STABLE_RESET_MS,
  startTimeoutMs = DEFAULT_START_TIMEOUT_MS
}) {
  const {
    parseCliJson,
    parseSignedInAccount,
    extractTunnelInfo,
    resolveKnownTunnelId,
    verifyStrictPrivateAcl,
    verifyStrictPortShow,
    verifySinglePort,
    tunnelHost,
    tunnelTarget,
    diagnostic,
    hostDiagnostic,
    isTunnelNotFound,
    exitReason
  } = helpers

  const entries = new Map()
  let storeWarning = null

  function createRuntimeEntry(config) {
    return {
      config,
      statusKind: 'stopped',
      state: '已停止',
      busy: false,
      login: false,
      tunnelUrl: null,
      resolvedTunnelId: null,
      localHealth: null,
      child: null,
      startedAt: 0,
      host: null,
      hasOutput: false,
      exitDiagnostic: null,
      stopping: false,
      exited: false,
      recovering: false,
      livenessInFlight: false,
      zeroHostChecks: 0,
      consecutiveRestarts: 0,
      restartCount: 0,
      lastRecoveryAt: null,
      lastRecoveryReason: null,
      lastError: null,
      startTimer: null,
      livenessTimer: null,
      restartTimer: null,
      stableTimer: null,
      closedPromise: null,
      resolveClosed: null,
      epoch: 0
    }
  }

  function loadInitial() {
    const { tunnels, warning } = loadCustomTunnels(storePath, {
      blockedPorts: new Set([DEFAULT_ORCA_RPC_PORT]),
      primaryNames: getPrimaryTunnelNames()
    })
    storeWarning = warning
    for (const cfg of tunnels) {
      entries.set(cfg.id, createRuntimeEntry(cfg))
    }
  }

  loadInitial()

  function persistAll() {
    const list = [...entries.values()].map((e) => e.config)
    saveCustomTunnels(storePath, list)
    storeWarning = null
  }

  function snapshotEntry(entry) {
    return {
      id: entry.config.id,
      label: entry.config.label,
      tunnelId: entry.config.tunnelId,
      port: entry.config.port,
      accessMode: entry.config.accessMode,
      healthUrl: entry.config.healthUrl,
      autoRestart: entry.config.autoRestart,
      autoStart: entry.config.autoStart,
      statusKind: entry.statusKind,
      state: entry.state,
      busy: entry.busy,
      login: entry.login,
      tunnelUrl: entry.tunnelUrl,
      resolvedTunnelId: entry.resolvedTunnelId,
      localHealth: entry.localHealth,
      restartCount: entry.restartCount,
      lastRecoveryAt: entry.lastRecoveryAt,
      lastRecoveryReason: entry.lastRecoveryReason,
      lastError: entry.lastError
    }
  }

  function summary() {
    let running = 0
    let reconnecting = 0
    let error = 0
    let loginRequired = 0
    let starting = 0
    for (const entry of entries.values()) {
      if (entry.statusKind === 'running') running++
      else if (entry.statusKind === 'reconnecting') reconnecting++
      else if (entry.statusKind === 'login_required') loginRequired++
      else if (entry.statusKind === 'error') error++
      else if (entry.statusKind === 'starting') starting++
    }
    return {
      total: entries.size,
      running,
      starting,
      reconnecting,
      error,
      loginRequired
    }
  }

  function status() {
    return {
      tunnels: [...entries.values()].map(snapshotEntry),
      summary: summary(),
      storeWarning
    }
  }

  function notify() {
    try {
      onChange()
    } catch {
      // Never allow observer errors to break tunnel supervision.
    }
  }

  function clearEntryTimers(entry) {
    clearTimeout(entry.startTimer)
    clearInterval(entry.livenessTimer)
    clearTimeout(entry.restartTimer)
    clearTimeout(entry.stableTimer)
    entry.startTimer = null
    entry.livenessTimer = null
    entry.restartTimer = null
    entry.stableTimer = null
  }

  async function terminateChild(entry) {
    const child = entry.child
    if (!child) {
      return
    }
    const closedPromise = entry.closedPromise
    try {
      if (!child.kill() && Number.isInteger(child.pid) && child.pid > 0) {
        await killPid(child.pid)
      }
    } catch {
      if (Number.isInteger(child.pid) && child.pid > 0) {
        await killPid(child.pid)
      }
    }
    if (closedPromise) {
      let timer
      await Promise.race([
        closedPromise,
        new Promise((resolve) => {
          timer = setTimeout(resolve, 2500)
        })
      ])
      clearTimeout(timer)
    }
    if (entry.child === child && Number.isInteger(child.pid) && child.pid > 0) {
      await killPid(child.pid)
      if (closedPromise) {
        let timer
        await Promise.race([
          closedPromise,
          new Promise((resolve) => {
            timer = setTimeout(resolve, 2000)
          })
        ])
        clearTimeout(timer)
      }
    }
    if (entry.child === child) {
      entry.child = null
    }
  }

  async function checkCliSignedIn() {
    try {
      const output = await run(['user', 'show'])
      const parsed = parseSignedInAccount(output)
      if (!parsed || parsed.error) {
        return {
          signedIn: false,
          loginRequired: parsed?.error ? true : false,
          error: parsed?.error ?? '未读取到当前电脑的微软登录状态，请稍后重试或重新登录。'
        }
      }
      return { signedIn: true, account: parsed.account, provider: parsed.provider }
    } catch (error) {
      if (error?.message === 'CLI unavailable') {
        return {
          signedIn: false,
          loginRequired: false,
          error: '请安装微软 Dev Tunnels CLI 并将 devtunnel.exe 加入 PATH，重启 Orca。'
        }
      }
      const reason = diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`)
      const isLogin = Boolean(reason && /登录微软账号/.test(reason))
      return {
        signedIn: false,
        loginRequired: isLogin,
        error: reason ?? '无法确认当前电脑的微软登录状态，请稍后重试。'
      }
    }
  }

  function formatCustomAclError(message) {
    if (typeof message !== 'string') {
      return message
    }
    return message
      .replace(/请更换(?:私有)?通道名称或点击「重置通道」。/g, '请更换新通道名称，或在命令行清理该远程通道配置后重试。')
      .replace(/请重试或点击「重置通道」。/g, '请更换新通道名称，或在命令行清理该远程通道配置后重试。')
      .replace(/请更新 Dev Tunnels 工具或点击「重置通道」。/g, '请更新 Dev Tunnels 工具或更换通道名称后重试。')
      .replace(/请点击「重置通道」。/g, '请更换新通道名称，或在命令行清理该远程通道配置后重试。')
  }

  async function inspectCustomTunnel(target, config, { allowEmpty = false } = {}) {
    let showRaw
    try {
      showRaw = await run(['show', target, '--json'])
    } catch (error) {
      if (isTunnelNotFound(error)) {
        return { notFound: true }
      }
      return {
        error:
          diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
          '无法查询通道信息，请检查 Dev Tunnels 版本与登录状态。'
      }
    }
    let info
    try {
      info = extractTunnelInfo(showRaw)
    } catch {
      return { error: '无法读取通道安全信息，为安全起见拒绝使用。' }
    }
    const aclError =
      config.accessMode === 'private'
        ? verifyStrictPrivateAcl(info)
        : verifyAnonymousModeAcl(info)
    if (aclError) {
      return { error: formatCustomAclError(aclError) }
    }
    const portCheck = verifySinglePort(info, String(config.port), { allowEmpty })
    if (portCheck.error) {
      return { error: formatCustomAclError(portCheck.error) }
    }
    let hasPortAnon = false
    if (!portCheck.needsPortCreate) {
      let portRaw
      try {
        portRaw = await run(['port', 'show', target, '-p', String(config.port), '--json'])
      } catch (error) {
        return {
          error:
            diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
            '无法查询通道端口访问控制信息，为安全起见拒绝使用。'
        }
      }
      if (config.accessMode === 'private') {
        const portErr = verifyStrictPortShow(portRaw, String(config.port))
        if (portErr) {
          return { error: formatCustomAclError(portErr) }
        }
      } else {
        const portResult = verifyAnonymousPortShow(portRaw, String(config.port), parseCliJson)
        if (portResult.error) {
          return { error: formatCustomAclError(portResult.error) }
        }
        hasPortAnon = portResult.hasAnonymousConnect
      }
    }
    const hasAnonymousConnect =
      config.accessMode === 'anonymous'
        ? hasTunnelAnonymousConnect(info) || hasPortAnon
        : false
    return {
      info,
      needsPortCreate: Boolean(portCheck.needsPortCreate),
      needsAnonymousAccess: config.accessMode === 'anonymous' && !hasAnonymousConnect
    }
  }

  async function runHealthProbe(entry) {
    const targetUrl = entry.config.healthUrl
    const targetPort = entry.config.port
    const runEpoch = entry.epoch
    if (!targetUrl) {
      entry.localHealth = null
      return null
    }
    const applyIfCurrent = (result) => {
      if (
        entries.get(entry.config.id) === entry &&
        entry.epoch === runEpoch &&
        entry.config.healthUrl === targetUrl &&
        entry.statusKind === 'running'
      ) {
        entry.localHealth = result
        notify()
        return result
      }
      return null
    }
    try {
      const result = await probeHealth(targetUrl, targetPort)
      return applyIfCurrent(result)
    } catch {
      return applyIfCurrent({ status: 'unreachable', httpStatus: null, checkedAt: Date.now() })
    }
  }

  function startLivenessLoop(entry, runEpoch) {
    clearInterval(entry.livenessTimer)
    if (livenessIntervalMs <= 0) {
      return
    }
    entry.livenessTimer = setInterval(() => {
      void runLivenessTick(entry, runEpoch)
    }, livenessIntervalMs)
    entry.livenessTimer.unref?.()
  }

  async function runLivenessTick(entry, runEpoch) {
    if (
      entries.get(entry.config.id) !== entry ||
      entry.epoch !== runEpoch ||
      entry.statusKind !== 'running' ||
      entry.stopping ||
      entry.recovering ||
      entry.livenessInFlight
    ) {
      return
    }
    entry.livenessInFlight = true
    try {
      const target = entry.resolvedTunnelId || entry.config.tunnelId
      let showRaw
      try {
        showRaw = await run(['show', target, '--json'])
      } catch (error) {
        if (entry.epoch !== runEpoch || entry.stopping || entry.recovering) {
          return
        }
        const rawErr = `${error?.stderr ?? ''}\n${error?.stdout ?? ''}\n${error?.message ?? ''}`
        if (isAuthExpiryOutput(rawErr) || isHostTokenRefreshFailure(rawErr)) {
          await handleAuthOrZombieFailure(entry, runEpoch, '通道登录凭证失效，正在检查登录状态')
        }
        return
      }
      if (entry.epoch !== runEpoch || entry.stopping || entry.recovering) {
        return
      }
      let info
      try {
        info = extractTunnelInfo(showRaw)
      } catch {
        return
      }
      const aclError =
        entry.config.accessMode === 'private'
          ? verifyStrictPrivateAcl(info)
          : verifyAnonymousModeAcl(info)
      if (aclError) {
        entry.stopping = true
        entry.epoch++
        clearEntryTimers(entry)
        await terminateChild(entry)
        entry.stopping = false
        entry.statusKind = 'error'
        entry.state = '安全核验未通过，已停止'
        entry.lastError = formatCustomAclError(aclError)
        entry.tunnelUrl = null
        notify()
        return
      }
      if (!entry.tunnelUrl) {
        const uri = extractPortUri(info, entry.config.port)
        if (uri) {
          entry.tunnelUrl = uri
          notify()
        }
      }
      const hostCount = extractHostConnections(info)
      if (hostCount === 0 && Date.now() - entry.startedAt >= zombieGraceMs) {
        entry.zeroHostChecks++
        if (entry.zeroHostChecks >= 2) {
          await handleAuthOrZombieFailure(
            entry,
            runEpoch,
            '检测到宿主机连接数归零（通道假死），已自动重启'
          )
          return
        }
      } else if (hostCount !== null && hostCount > 0) {
        entry.zeroHostChecks = 0
      }
      if (entry.config.healthUrl) {
        await runHealthProbe(entry)
      }
    } finally {
      entry.livenessInFlight = false
    }
  }

  function scheduleRestart(entry, runEpoch, reason) {
    if (entries.get(entry.config.id) !== entry || entry.epoch !== runEpoch || entry.stopping) {
      return
    }
    if (!entry.config.autoRestart) {
      entry.statusKind = 'error'
      entry.state = '已停止（异常）'
      entry.lastError = redactSensitive(reason)
      entry.tunnelUrl = null
      notify()
      return
    }
    if (entry.consecutiveRestarts >= maxConsecutiveRestarts) {
      entry.statusKind = 'error'
      entry.state = '自动恢复已暂停'
      entry.lastError = `连续自动重启 ${maxConsecutiveRestarts} 次仍未恢复，请检查网络或手动重启。`
      entry.tunnelUrl = null
      notify()
      return
    }
    const idx = Math.min(entry.consecutiveRestarts, backoffMs.length - 1)
    const delay = backoffMs[idx]
    entry.consecutiveRestarts++
    entry.restartCount++
    entry.lastRecoveryAt = Date.now()
    entry.lastRecoveryReason = redactSensitive(reason)
    entry.lastError = null
    entry.tunnelUrl = null
    entry.statusKind = 'reconnecting'
    entry.state = `重连中（${Math.max(1, Math.round(delay / 1000))} 秒后重试）…`
    notify()

    clearTimeout(entry.restartTimer)
    const triggerAutoRestart = () => {
      entry.restartTimer = null
      if (entries.get(entry.config.id) !== entry || entry.epoch !== runEpoch || entry.stopping) {
        return
      }
      if (entry.busy) {
        entry.restartTimer = setTimeout(triggerAutoRestart, 50)
        entry.restartTimer.unref?.()
        return
      }
      void startInternal(entry, { isAutoRestart: true, expectedEpoch: runEpoch })
    }
    entry.restartTimer = setTimeout(triggerAutoRestart, delay)
    entry.restartTimer.unref?.()
  }

  async function handleAuthOrZombieFailure(entry, runEpoch, recoveryReason) {
    if (
      entries.get(entry.config.id) !== entry ||
      entry.epoch !== runEpoch ||
      entry.stopping ||
      entry.recovering
    ) {
      return
    }
    entry.recovering = true
    clearEntryTimers(entry)
    const runRecovery = (async () => {
      try {
        await terminateChild(entry)
        if (entries.get(entry.config.id) !== entry || entry.epoch !== runEpoch || entry.stopping) {
          return
        }
        const auth = await checkCliSignedIn()
        if (entries.get(entry.config.id) !== entry || entry.epoch !== runEpoch || entry.stopping) {
          return
        }
        if (!auth.signedIn) {
          entry.statusKind = auth.loginRequired ? 'login_required' : 'error'
          entry.login = Boolean(auth.loginRequired)
          entry.state = auth.loginRequired ? '需重新登录' : '登录状态异常'
          entry.lastError = auth.loginRequired ? SIGN_IN_MESSAGE : auth.error
          entry.tunnelUrl = null
          notify()
          return
        }
        scheduleRestart(entry, runEpoch, recoveryReason)
      } finally {
        entry.recovering = false
        entry.recoveryPromise = null
      }
    })()
    entry.recoveryPromise = runRecovery
    await runRecovery
  }

  async function startInternal(
    entry,
    {
      isAutoRestart = false,
      expectedEpoch = null,
      extraPrimaryNames = new Set(),
      isCancelled = null
    } = {}
  ) {
    if (entries.get(entry.config.id) !== entry) {
      return { error: '未找到该附加通道配置。' }
    }
    if (entry.busy) {
      return { error: '该通道正在处理操作，请稍候。' }
    }
    if (entry.child && !entry.stopping && !entry.exited) {
      return { ok: true, tunnel: snapshotEntry(entry) }
    }

    const runEpoch = isAutoRestart && expectedEpoch !== null ? expectedEpoch : ++entry.epoch
    if (!isAutoRestart) {
      entry.consecutiveRestarts = 0
      entry.restartCount = 0
      entry.lastRecoveryAt = null
      entry.lastRecoveryReason = null
    }
    clearEntryTimers(entry)
    entry.busy = true
    entry.stopping = false
    entry.exited = false
    entry.recovering = false
    entry.login = false
    entry.lastError = null
    entry.exitDiagnostic = null
    entry.hasOutput = false
    entry.host = null
    entry.zeroHostChecks = 0
    entry.statusKind = isAutoRestart ? 'reconnecting' : 'starting'
    entry.state = isAutoRestart ? '正在自动重启通道…' : '正在核验并启动通道…'
    notify()

    const abortIfCancelled = () => {
      if (entry.epoch !== runEpoch || entry.stopping) {
        return { error: '已取消', cancelled: true }
      }
      if (isCancelled?.()) {
        entry.statusKind = 'stopped'
        entry.state = '已停止'
        entry.tunnelUrl = null
        entry.lastError = null
        return { error: '已取消', cancelled: true }
      }
      return null
    }

    try {
      const blockedPorts = await getOrcaPorts()
      let cancelled = abortIfCancelled()
      if (cancelled) {
        return cancelled
      }
      if (
        entry.config.accessMode === 'anonymous' &&
        (entry.config.port === DEFAULT_ORCA_RPC_PORT || blockedPorts.has(entry.config.port))
      ) {
        const msg = `安全限制：禁止对 Orca 本地服务端口（${entry.config.port}）开启匿名访问。`
        entry.statusKind = 'error'
        entry.state = '安全策略拒绝'
        entry.lastError = msg
        notify()
        return { error: msg }
      }

      const primaryNames = new Set([...getPrimaryTunnelNames(), ...extraPrimaryNames])
      const base = tunnelBaseName(entry.config.tunnelId)
      for (const reserved of primaryNames) {
        if (reserved && tunnelBaseName(reserved) === base) {
          const msg = '通道名称不能与「手机远程连接」主通道冲突，请修改名称后再启动。'
          entry.statusKind = 'error'
          entry.state = '名称冲突'
          entry.lastError = msg
          notify()
          return { error: msg }
        }
      }

      const auth = await checkCliSignedIn()
      cancelled = abortIfCancelled()
      if (cancelled) {
        return cancelled
      }
      if (!auth.signedIn) {
        if (isAutoRestart && !auth.loginRequired && entry.config.autoRestart) {
          scheduleRestart(entry, runEpoch, auth.error)
          return { ok: true, tunnel: snapshotEntry(entry) }
        }
        entry.statusKind = auth.loginRequired ? 'login_required' : 'error'
        entry.login = Boolean(auth.loginRequired)
        entry.state = auth.loginRequired ? '需重新登录' : '登录状态异常'
        entry.lastError = auth.loginRequired ? SIGN_IN_MESSAGE : auth.error
        notify()
        return { error: entry.lastError, login: entry.login }
      }

      let target = entry.config.tunnelId
      let inspected = await inspectCustomTunnel(target, entry.config, { allowEmpty: true })
      cancelled = abortIfCancelled()
      if (cancelled) {
        return cancelled
      }
      if (inspected.error) {
        const isSecurityReject = /安全起见|访问控制|匿名访问|组织或租户|额外访问授权|其他转发端口|协议不符合/.test(
          inspected.error
        )
        if (isAutoRestart && !isSecurityReject && entry.config.autoRestart) {
          scheduleRestart(entry, runEpoch, inspected.error)
          return { ok: true, tunnel: snapshotEntry(entry) }
        }
        entry.statusKind = 'error'
        entry.state = '核验未通过'
        entry.lastError = inspected.error
        notify()
        return { error: inspected.error }
      }

      let modifiedRemote = false
      if (inspected.notFound) {
        if (target.includes('.')) {
          const msg = `未找到已有通道「${target}」。如需新建通道，请去掉区域后缀（例如仅填写 ${base}）。`
          entry.statusKind = 'error'
          entry.state = '通道不存在'
          entry.lastError = msg
          notify()
          return { error: msg }
        }
        let createRaw
        try {
          createRaw = await run(['create', target, '--expiration', '30d', '--json'])
        } catch (error) {
          const msg =
            diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
            '创建附加通道失败，请检查通道名称与账号配额。'
          entry.statusKind = 'error'
          entry.state = '创建失败'
          entry.lastError = msg
          notify()
          return { error: msg }
        }
        let createdInfo
        try {
          createdInfo = extractTunnelInfo(createRaw)
        } catch {
          const msg = '无法读取新建通道的结果，请检查 Dev Tunnels 版本。'
          entry.statusKind = 'error'
          entry.state = '创建失败'
          entry.lastError = msg
          notify()
          return { error: msg }
        }
        target = resolveKnownTunnelId(createdInfo) || target
        modifiedRemote = true
        inspected = {
          info: createdInfo,
          needsPortCreate: true,
          needsAnonymousAccess: entry.config.accessMode === 'anonymous'
        }
      } else {
        target = resolveKnownTunnelId(inspected.info) || target
      }

      cancelled = abortIfCancelled()
      if (cancelled) {
        return cancelled
      }

      if (inspected.needsPortCreate) {
        try {
          await run([
            'port',
            'create',
            target,
            '-p',
            String(entry.config.port),
            '--protocol',
            'http',
            '--json'
          ])
        } catch (error) {
          const msg =
            diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
            '为通道配置本地端口失败，请检查 Dev Tunnels 版本与权限。'
          entry.statusKind = 'error'
          entry.state = '端口配置失败'
          entry.lastError = msg
          notify()
          return { error: msg }
        }
        modifiedRemote = true
      }

      cancelled = abortIfCancelled()
      if (cancelled) {
        return cancelled
      }

      if (inspected.needsAnonymousAccess) {
        try {
          await run(['access', 'create', target, '--anonymous', '--scopes', 'connect', '--json'])
        } catch (error) {
          const msg =
            diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
            '配置匿名访问规则失败，请检查组织策略是否允许匿名 Dev Tunnel。'
          entry.statusKind = 'error'
          entry.state = '权限配置失败'
          entry.lastError = msg
          notify()
          return { error: msg }
        }
        modifiedRemote = true
      }

      if (modifiedRemote) {
        const verified = await inspectCustomTunnel(target, entry.config, { allowEmpty: false })
        cancelled = abortIfCancelled()
        if (cancelled) {
          return cancelled
        }
        if (verified.error || verified.notFound) {
          const msg =
            verified.error ?? '通道初始化后安全核验未通过，为安全起见拒绝启动。'
          entry.statusKind = 'error'
          entry.state = '核验未通过'
          entry.lastError = msg
          notify()
          return { error: msg }
        }
        if (entry.config.accessMode === 'anonymous' && verified.needsAnonymousAccess) {
          const msg = '未能确认匿名访问规则已生效，请检查组织策略后重试。'
          entry.statusKind = 'error'
          entry.state = '权限未生效'
          entry.lastError = msg
          notify()
          return { error: msg }
        }
        inspected = verified
      }

      entry.resolvedTunnelId = resolveKnownTunnelId(inspected.info) || target
      const knownUrl = extractPortUri(inspected.info, entry.config.port)
      const portStr = String(entry.config.port)

      const child = launch(entry.resolvedTunnelId)
      entry.child = child
      entry.closedPromise = new Promise((resolve) => {
        entry.resolveClosed = resolve
      })

      let resolveReady
      const readyPromise = new Promise((resolve) => {
        resolveReady = resolve
      })

      const flush = []

      child.on('error', (error) => {
        if (entry.child !== child || entry.epoch !== runEpoch || entry.stopping || entry.exited) {
          return
        }
        clearTimeout(entry.startTimer)
        entry.exited = true
        entry.child = null
        entry.statusKind = 'error'
        entry.state = '启动失败'
        entry.lastError =
          error.code === 'ENOENT'
            ? '找不到 Dev Tunnels 工具，请检查 PATH。'
            : '无法启动通道进程，请检查 Dev Tunnels 是否可正常运行。'
        entry.tunnelUrl = null
        resolveReady?.()
        entry.resolveClosed?.()
        notify()
      })

      const markRunning = (host) => {
        if (entry.child !== child || entry.epoch !== runEpoch || entry.stopping || entry.exited) {
          return
        }
        clearTimeout(entry.startTimer)
        entry.host = host || entry.host
        entry.tunnelUrl = entry.host ? `https://${entry.host}` : knownUrl
        entry.startedAt = Date.now()
        entry.zeroHostChecks = 0
        entry.statusKind = 'running'
        entry.state = '运行中'
        entry.lastError = null
        entry.login = false
        resolveReady?.()
        clearTimeout(entry.stableTimer)
        entry.stableTimer = setTimeout(() => {
          if (entry.epoch === runEpoch && entry.statusKind === 'running') {
            entry.consecutiveRestarts = 0
          }
        }, stableResetMs)
        entry.stableTimer.unref?.()
        startLivenessLoop(entry, runEpoch)
        if (entry.config.healthUrl) {
          void runHealthProbe(entry)
        }
        notify()
      }

      const handleOutputLine = (line) => {
        if (entry.child !== child || entry.epoch !== runEpoch || entry.stopping) {
          return
        }
        const text = stripVTControlCharacters(line).trim()
        if (/[^\p{C}\s\uFFFD]/u.test(text)) {
          entry.hasOutput = true
          entry.exitDiagnostic ??= hostDiagnostic(text)
        }
        if (isHostTokenRefreshFailure(text)) {
          void handleAuthOrZombieFailure(
            entry,
            runEpoch,
            '通道令牌刷新失效（Unauthorized），已自动重启'
          )
          return
        }
        if (isAuthExpiryOutput(text) && !entry.recovering) {
          void handleAuthOrZombieFailure(
            entry,
            runEpoch,
            '检测到登录或令牌失效，已检查登录状态并重启'
          )
          return
        }
        if (entry.exited) {
          return
        }
        const readyTarget = tunnelTarget(line)
        if (readyTarget) {
          entry.resolvedTunnelId = readyTarget
          if (!entry.host && knownUrl) {
            markRunning(knownUrl.replace(/^https:\/\//, ''))
          }
        }
        if (!entry.host) {
          const detectedHost = tunnelHost(line, portStr)
          if (detectedHost) {
            markRunning(detectedHost)
          }
        }
      }

      for (const stream of [child.stdout, child.stderr]) {
        if (!stream) continue
        const decoder = new StringDecoder('utf8')
        let tail = ''
        const finish = () => {
          tail = boundedLine(tail, decoder.end())
          if (tail && entry.child === child && entry.epoch === runEpoch && !entry.stopping) {
            handleOutputLine(tail)
          }
          tail = ''
        }
        flush.push(finish)
        stream.once('end', finish)
        stream.on('data', (chunk) => {
          if (entry.child !== child || entry.epoch !== runEpoch || entry.stopping) {
            return
          }
          const text = typeof chunk === 'string' ? chunk : decoder.write(chunk)
          let start = 0
          for (const newline of text.matchAll(/[\r\n]/g)) {
            handleOutputLine(boundedLine(tail, text.slice(start, newline.index)))
            tail = ''
            start = newline.index + 1
          }
          tail = boundedLine(tail, text.slice(start))
        })
      }

      child.once('close', (code, signal) => {
        if (entry.child !== child) {
          entry.resolveClosed?.()
          return
        }
        for (const finish of flush) {
          finish()
        }
        clearTimeout(entry.startTimer)
        clearInterval(entry.livenessTimer)
        clearTimeout(entry.stableTimer)
        entry.exited = true
        entry.child = null
        resolveReady?.()
        entry.resolveClosed?.()

        if (entry.stopping || entry.epoch !== runEpoch) {
          return
        }
        if (entry.recovering) {
          return
        }
        const reason = entry.exitDiagnostic
        const isPermanent =
          reason &&
          /访问被拒绝|配额已满|参数不被当前版本识别|地址已被占用/.test(reason)
        if (reason && /登录微软账号/.test(reason)) {
          void handleAuthOrZombieFailure(entry, runEpoch, '通道鉴权异常，已检查登录状态')
          return
        }
        if (entry.config.autoRestart && !isPermanent) {
          scheduleRestart(
            entry,
            runEpoch,
            `通道进程意外退出（${exitReason(code, signal)}）${reason ? `：${reason}` : ''}`
          )
          return
        }
        entry.statusKind = 'error'
        entry.state = '已停止（异常）'
        entry.tunnelUrl = null
        entry.lastError =
          reason ??
          `通道进程退出（${exitReason(code, signal)}）。${entry.hasOutput ? '有输出，但未识别错误类型。' : '未收到有效输出。'}`
        notify()
      })

      entry.startTimer = setTimeout(() => {
        if (entry.child === child && entry.epoch === runEpoch && entry.statusKind !== 'running') {
          const runTimeout = (async () => {
            entry.recovering = true
            try {
              await terminateChild(entry)
              if (entry.epoch !== runEpoch || entry.stopping) {
                return
              }
              if (entry.config.autoRestart && isAutoRestart) {
                scheduleRestart(entry, runEpoch, '通道启动超时（45 秒），已重试')
                return
              }
              entry.statusKind = 'error'
              entry.state = '启动超时'
              entry.tunnelUrl = null
              entry.lastError =
                entry.exitDiagnostic ??
                '通道启动超时（45 秒），未获得可用连接地址，请检查网络后重试。'
              notify()
            } finally {
              entry.recovering = false
              entry.recoveryPromise = null
              resolveReady?.()
            }
          })()
          entry.recoveryPromise = runTimeout
          void runTimeout
        }
      }, startTimeoutMs)
      entry.startTimer.unref?.()

      await readyPromise
      if (entry.recoveryPromise) {
        await entry.recoveryPromise
      }

      if (entry.statusKind === 'running') {
        return { ok: true, tunnel: snapshotEntry(entry) }
      }
      if (entry.statusKind === 'reconnecting') {
        return { ok: true, tunnel: snapshotEntry(entry) }
      }
      return {
        error: entry.lastError ?? '通道未能成功启动，请稍后重试。',
        login: entry.login,
        tunnel: snapshotEntry(entry)
      }
    } catch {
      if (entry.epoch === runEpoch && !entry.stopping) {
        entry.statusKind = 'error'
        entry.state = '启动失败'
        entry.lastError = '启动通道时发生未知错误，请检查 Dev Tunnels 环境后重试。'
        notify()
      }
      return { error: entry.lastError ?? '启动通道失败。' }
    } finally {
      entry.busy = false
      notify()
    }
  }

  async function save(input) {
    const blockedPorts = await getOrcaPorts()
    const extraPrimary =
      typeof input?.primaryTunnelName === 'string' && input.primaryTunnelName.trim()
        ? [input.primaryTunnelName.trim()]
        : []
    const primaryNames = new Set([...getPrimaryTunnelNames(), ...extraPrimary])

    let validated
    try {
      validated = validateCustomTunnelConfig(input, { blockedPorts, primaryNames })
    } catch (error) {
      return { error: error.message }
    }

    const requestedId =
      typeof input?.id === 'string' && input.id.trim() ? input.id.trim() : null
    const existing = requestedId ? entries.get(requestedId) : null
    if (requestedId && !existing) {
      return { error: '未找到要编辑的附加通道配置。' }
    }
    if (!existing && entries.size >= MAX_CUSTOM_TUNNELS) {
      return { error: `最多支持配置 ${MAX_CUSTOM_TUNNELS} 个附加通道，请先移除不再使用的项。` }
    }

    const targetBase = tunnelBaseName(validated.tunnelId)
    for (const [id, entry] of entries.entries()) {
      if (existing && id === existing.config.id) continue
      if (tunnelBaseName(entry.config.tunnelId) === targetBase) {
        return { error: `已存在同名通道「${entry.config.tunnelId}」，请勿重复添加。` }
      }
    }

    if (existing) {
      const isLive =
        existing.statusKind === 'running' ||
        existing.statusKind === 'starting' ||
        existing.statusKind === 'reconnecting'
      const coreChanged =
        existing.config.tunnelId !== validated.tunnelId ||
        existing.config.port !== validated.port ||
        existing.config.accessMode !== validated.accessMode
      if (isLive && coreChanged) {
        return { error: '通道运行中不可修改通道 ID、端口或访问权限，请先停止后再编辑。' }
      }
      const prevConfig = existing.config
      const nextConfig = { ...validated, id: existing.config.id }
      const healthUrlChanged = prevConfig.healthUrl !== nextConfig.healthUrl
      existing.config = nextConfig
      try {
        persistAll()
      } catch {
        existing.config = prevConfig
        return { error: '保存本地配置失败，请检查用户目录写入权限。' }
      }
      if (!nextConfig.autoRestart && existing.statusKind === 'reconnecting') {
        clearTimeout(existing.restartTimer)
        existing.restartTimer = null
        existing.statusKind = 'stopped'
        existing.state = '已停止'
        existing.consecutiveRestarts = 0
      }
      if (!nextConfig.healthUrl) {
        existing.localHealth = null
      } else if (healthUrlChanged && existing.statusKind === 'running') {
        existing.localHealth = null
        void runHealthProbe(existing)
      }
      notify()
      return { ok: true, tunnel: snapshotEntry(existing) }
    }

    const entry = createRuntimeEntry(validated)
    entries.set(validated.id, entry)
    try {
      persistAll()
    } catch {
      entries.delete(validated.id)
      return { error: '保存本地配置失败，请检查用户目录写入权限。' }
    }
    notify()
    return { ok: true, tunnel: snapshotEntry(entry) }
  }

  async function stop(input) {
    const id = typeof input === 'string' ? input.trim() : String(input?.id ?? '').trim()
    const entry = entries.get(id)
    if (!entry) {
      return { error: '未找到该附加通道。' }
    }
    entry.stopping = true
    entry.epoch++
    clearEntryTimers(entry)
    await terminateChild(entry)
    entry.stopping = false
    entry.recovering = false
    entry.exited = false
    entry.statusKind = 'stopped'
    entry.state = '已停止'
    entry.login = false
    entry.tunnelUrl = null
    entry.localHealth = null
    entry.lastError = null
    entry.zeroHostChecks = 0
    entry.consecutiveRestarts = 0
    notify()
    return { ok: true, tunnel: snapshotEntry(entry) }
  }

  async function start(input) {
    const id = typeof input === 'string' ? input.trim() : String(input?.id ?? '').trim()
    const entry = entries.get(id)
    if (!entry) {
      return { error: '未找到该附加通道。' }
    }
    const extraPrimaryNames = new Set(
      typeof input?.primaryTunnelName === 'string' && input.primaryTunnelName.trim()
        ? [input.primaryTunnelName.trim()]
        : []
    )
    return startInternal(entry, { isAutoRestart: false, extraPrimaryNames })
  }

  async function restart(input) {
    const id = typeof input === 'string' ? input.trim() : String(input?.id ?? '').trim()
    const entry = entries.get(id)
    if (!entry) {
      return { error: '未找到该附加通道。' }
    }
    await stop({ id })
    return start(input)
  }

  async function remove(input) {
    const id = typeof input === 'string' ? input.trim() : String(input?.id ?? '').trim()
    const entry = entries.get(id)
    if (!entry) {
      return { error: '未找到该附加通道。' }
    }
    await stop({ id })
    entries.delete(id)
    try {
      persistAll()
    } catch {
      entries.set(id, entry)
      return { error: '更新本地配置文件失败，请稍后重试。' }
    }
    notify()
    return { ok: true, id }
  }

  async function probeHealthById(input) {
    const id = typeof input === 'string' ? input.trim() : String(input?.id ?? '').trim()
    const entry = entries.get(id)
    if (!entry) {
      return { error: '未找到该附加通道。' }
    }
    if (!entry.config.healthUrl) {
      return { error: '该通道未配置本地健康检查地址。' }
    }
    const localHealth = await runHealthProbe(entry)
    return { ok: true, localHealth, tunnel: snapshotEntry(entry) }
  }

  function stopAllSync() {
    for (const entry of entries.values()) {
      entry.stopping = true
      entry.epoch++
      clearEntryTimers(entry)
      const child = entry.child
      entry.child = null
      if (child) {
        try {
          if (!child.kill() && Number.isInteger(child.pid) && child.pid > 0) {
            void killPid(child.pid)
          }
        } catch {
          if (Number.isInteger(child.pid) && child.pid > 0) {
            void killPid(child.pid)
          }
        }
      }
      entry.statusKind = 'stopped'
      entry.state = '已停止'
      entry.tunnelUrl = null
    }
  }

  async function startAutoStart({ isCancelled } = {}) {
    if (isCancelled?.()) {
      return { attempted: 0, started: 0, failed: 0 }
    }
    const candidates = [...entries.values()].filter(
      (entry) =>
        entry.config.autoStart === true &&
        !entry.busy &&
        entry.statusKind !== 'running' &&
        entry.statusKind !== 'starting' &&
        entry.statusKind !== 'reconnecting'
    )
    let attempted = 0
    let started = 0
    let failed = 0
    const results = await Promise.allSettled(
      candidates.map(async (entry) => {
        if (isCancelled?.()) {
          return { cancelled: true }
        }
        attempted++
        const res = await startInternal(entry, { isAutoRestart: false, isCancelled })
        if (isCancelled?.()) {
          if (
            entry.child ||
            entry.statusKind === 'running' ||
            entry.statusKind === 'starting' ||
            entry.statusKind === 'reconnecting'
          ) {
            await stop({ id: entry.config.id })
          }
          return { cancelled: true }
        }
        return res
      })
    )
    for (const settled of results) {
      if (settled.status === 'fulfilled') {
        if (settled.value?.cancelled) continue
        if (settled.value?.ok) started++
        else failed++
      } else {
        failed++
      }
    }
    return { attempted, started, failed }
  }

  async function stopAll() {
    const ids = [...entries.keys()]
    await Promise.all(ids.map((id) => stop({ id })))
  }

  return {
    status,
    summary,
    save,
    remove,
    start,
    startAutoStart,
    stop,
    restart,
    probeHealth: probeHealthById,
    stopAll,
    stopAllSync
  }
}
