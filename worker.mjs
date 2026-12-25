import { execFile, spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { STATUS_CODES } from 'node:http'
import { StringDecoder } from 'node:string_decoder'
import { promisify, stripVTControlCharacters } from 'node:util'
import { existsSync, readFileSync } from 'node:fs'
import { isAbsolute, join, delimiter } from 'node:path'
import { constants, hostname } from 'node:os'
import qr from './qr.mjs'
import { boundedLine, diagnosticFields, redactSensitive } from './host-output.mjs'
import {
  createCustomTunnelManager,
  defaultStoreDir,
  extractHostConnections,
  isAuthExpiryOutput,
  isHostTokenRefreshFailure,
  writeJsonAtomic
} from './custom-tunnels.mjs'

const DEFAULT_PRIMARY_BACKOFF_MS = [3000, 10000, 30000, 60000]
const DEFAULT_PRIMARY_MAX_CONSECUTIVE_RESTARTS = 5
const DEFAULT_PRIMARY_LIVENESS_INTERVAL_MS = 60000
const DEFAULT_PRIMARY_ZOMBIE_GRACE_MS = 30000
const DEFAULT_PRIMARY_STABLE_RESET_MS = 300000

const guid =
  /^(?!00000000-0000-0000-0000-000000000000$)[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i
const tunnelNamePattern = /^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$/
const deviceIdPattern = /^[a-zA-Z0-9._-]{1,128}$/
const safeExePattern = /^[a-zA-Z0-9._-]+\.exe$/i
const options = { windowsHide: true, shell: false }
const computer = hostname()
  .replace(/[^a-zA-Z0-9._-]/g, '-')
  .slice(0, 63)

export { redactSensitive }

export function validateTunnelName(name) {
  const value = typeof name === 'string' ? name.trim() : ''
  if (!tunnelNamePattern.test(value)) {
    throw new Error('Invalid tunnel name')
  }
  return value
}

export function defaultTunnelName(name = computer) {
  const slug = String(name ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
  const trimmed = (slug ? `orca-${slug}` : 'orca-desktop').slice(0, 40).replace(/-+$/, '')
  return tunnelNamePattern.test(trimmed) ? trimmed : 'orca-desktop'
}

export function defaultPrimarySettingsPath(opts = {}) {
  return join(defaultStoreDir(opts), 'primary-settings.json')
}

export function loadPrimarySettings(filePath) {
  const fallback = { autoStart: false, namedTunnel: null }
  if (!filePath || !existsSync(filePath)) {
    return fallback
  }
  let parsed
  try {
    parsed = JSON.parse(readFileSync(filePath, 'utf8'))
  } catch {
    return fallback
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return fallback
  }
  let namedTunnel = null
  if (typeof parsed.namedTunnel === 'string' && parsed.namedTunnel.trim()) {
    try {
      namedTunnel = validateTunnelName(parsed.namedTunnel)
    } catch {
      namedTunnel = null
    }
  }
  return {
    autoStart: parsed.autoStart === true,
    namedTunnel
  }
}

export function savePrimarySettings(filePath, settings) {
  const autoStart = settings?.autoStart === true
  let namedTunnel = null
  if (typeof settings?.namedTunnel === 'string' && settings.namedTunnel.trim()) {
    namedTunnel = validateTunnelName(settings.namedTunnel)
  } else if (
    settings?.namedTunnel !== null &&
    settings?.namedTunnel !== undefined &&
    settings?.namedTunnel !== ''
  ) {
    throw new Error('Invalid tunnel name')
  }
  writeJsonAtomic(filePath, {
    version: 1,
    autoStart,
    namedTunnel
  })
  return { autoStart, namedTunnel }
}

function findMatchingBrace(text, start) {
  let depth = 0
  let inString = false
  let escaped = false
  for (let i = start; i < text.length; i++) {
    const ch = text[i]
    if (inString) {
      if (escaped) {
        escaped = false
      } else if (ch === '\\') {
        escaped = true
      } else if (ch === '"') {
        inString = false
      }
      continue
    }
    if (ch === '"') {
      inString = true
    } else if (ch === '{') {
      depth++
    } else if (ch === '}') {
      depth--
      if (depth === 0) {
        return i
      }
    }
  }
  return -1
}

export function parseCliJson(output) {
  const text = stripVTControlCharacters(String(output ?? '')).trim()
  let lastValid
  let found = false
  for (let i = 0; i < text.length; i++) {
    if (text[i] !== '{') {
      continue
    }
    const end = findMatchingBrace(text, i)
    if (end === -1) {
      continue
    }
    try {
      const parsed = JSON.parse(text.slice(i, end + 1))
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        lastValid = parsed
        found = true
        i = end
      }
    } catch {
      // Ignore non-JSON brace fragments in CLI banners.
    }
  }
  if (!found) {
    throw new Error('Invalid CLI JSON output')
  }
  return lastValid
}

async function cli(args) {
  const { stdout } = await promisify(execFile)(executable('devtunnel.exe'), args, {
    ...options,
    timeout: args[1] === 'login' ? 90000 : 15000,
    maxBuffer: 65536
  })
  return stripVTControlCharacters(stdout).trim()
}

function isExactPort(value, expectedPort) {
  if (typeof value === 'number') {
    return Number.isInteger(value) && value === expectedPort
  }
  if (typeof value === 'string') {
    return /^[1-9]\d{0,4}$/.test(value) && Number(value) === expectedPort
  }
  return false
}

export function connectTokenClaims(offer, host, token, expectedTunnel) {
  const [label, clusterFromHost] = host.split('.')
  const [id, cluster = clusterFromHost] = expectedTunnel
    ? expectedTunnel.split('.')
    : [label.slice(0, -offer.port.length - 1), clusterFromHost]
  if (
    tunnelHost(`https://${host}`, offer.port) !== host ||
    !id ||
    cluster !== clusterFromHost ||
    !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(token)
  ) {
    throw new Error('Invalid tunnel')
  }
  const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString())
  if (!claims || typeof claims !== 'object' || Array.isArray(claims)) {
    throw new Error('Invalid tunnel scope')
  }
  const nowMs = Date.now()
  const expectedPort = Number(offer.port)
  const ports = claims.tunnelPorts
  const maxValidExpSec = 8640000000 // ~year 2243, prevents Date overflow while staying positive/finite
  if (
    claims.tunnelId !== id ||
    claims.clusterId !== cluster ||
    typeof claims.scp !== 'string' ||
    claims.scp !== 'connect' ||
    (claims.scopes !== undefined &&
      !(Array.isArray(claims.scopes) && claims.scopes.length === 1 && claims.scopes[0] === 'connect')) ||
    !Number.isSafeInteger(claims.exp) ||
    claims.exp <= 0 ||
    claims.exp > maxValidExpSec ||
    claims.exp * 1000 <= nowMs ||
    (claims.nbf !== undefined &&
      (!Number.isSafeInteger(claims.nbf) ||
        claims.nbf <= 0 ||
        claims.nbf > claims.exp ||
        claims.nbf * 1000 > nowMs + 300_000)) ||
    (claims.iat !== undefined &&
      (!Number.isSafeInteger(claims.iat) || claims.iat <= 0 || claims.iat > claims.exp)) ||
    (claims.portNumber !== undefined && !isExactPort(claims.portNumber, expectedPort)) ||
    (ports !== undefined &&
      !isExactPort(ports, expectedPort) &&
      !(Array.isArray(ports) && ports.length === 1 && isExactPort(ports[0], expectedPort)))
  ) {
    throw new Error('Invalid tunnel scope')
  }
  return claims
}

export function connectPayload(offer, host, token, expectedTunnel) {
  connectTokenClaims(offer, host, token, expectedTunnel)
  const { port: _port, ...pair } = offer
  return `orca-devtunnel:v2:${JSON.stringify({
    computer,
    mobile: { v: 2, scope: 'mobile', endpoint: `wss://${host}`, ...pair },
    token
  })}`
}

export function tunnelTarget(line) {
  const text = stripVTControlCharacters(line).trim()
  const match =
    /\bReady to accept connections for tunnel:\s*([a-z0-9][a-z0-9-]{0,62}\.[a-z0-9]{1,32})\b/i.exec(
      text
    )
  return match ? match[1] : null
}

export function extractToken(output) {
  const text = stripVTControlCharacters(String(output ?? '')).trim()
  if (/^[\w-]+\.[\w-]+\.[\w-]+$/.test(text)) {
    return text
  }
  try {
    const parsed = parseCliJson(text)
    if (
      typeof parsed?.token === 'string' &&
      /^[\w-]+\.[\w-]+\.[\w-]+$/.test(parsed.token.trim())
    ) {
      return parsed.token.trim()
    }
  } catch {
    // Fall back to text lines.
  }
  for (const line of text.split(/\r?\n/)) {
    const match = /^\s*Token:\s*([\w-]+\.[\w-]+\.[\w-]+)\s*$/i.exec(line)
    if (match) {
      return match[1]
    }
  }
  throw new Error('Invalid tunnel token output')
}

function isSafeWinDir(dir) {
  if (typeof dir !== 'string') {
    return false
  }
  const clean = dir.trim().replace(/^"+|"+$/g, '').trim()
  // Require explicit drive-rooted absolute Windows path; reject relative, ".", drive-relative "\dir", "..", and UNC paths.
  if (!clean || !isAbsolute(clean) || !/^[a-zA-Z]:[\\/]/.test(clean)) {
    return false
  }
  if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(clean)) {
    return false
  }
  return true
}

export function executable(
  name,
  { env = process.env, exists = existsSync, platform = process.platform } = {}
) {
  if (platform !== 'win32') {
    throw new Error('Windows only')
  }
  if (typeof name !== 'string' || !safeExePattern.test(name)) {
    throw new Error('CLI unavailable')
  }
  const seen = new Set()
  const dirs = []
  const addDir = (raw) => {
    if (!isSafeWinDir(raw)) {
      return
    }
    const clean = raw.trim().replace(/^"+|"+$/g, '').trim()
    const key = clean.toLowerCase()
    if (!seen.has(key)) {
      seen.add(key)
      dirs.push(clean)
    }
  }
  for (const dir of (env.PATH || env.Path || '').split(delimiter)) {
    addDir(dir)
  }
  if (env.LOCALAPPDATA) {
    addDir(join(env.LOCALAPPDATA, 'Microsoft', 'WinGet', 'Links'))
    addDir(join(env.LOCALAPPDATA, 'Programs', 'orca', 'resources', 'bin'))
    addDir(join(env.LOCALAPPDATA, 'Microsoft', 'DevTunnels'))
  }
  if (env.ProgramFiles) {
    addDir(join(env.ProgramFiles, 'Microsoft Dev Tunnels'))
  }
  for (const dir of dirs) {
    const file = join(dir, name)
    if (exists(file)) {
      return file
    }
  }
  throw new Error('CLI unavailable')
}

async function runOrcaCli(args) {
  const { stdout } = await promisify(execFile)(executable('orca.exe'), args, {
    ...options,
    timeout: 15000,
    maxBuffer: 512 * 1024
  })
  return parseCliJson(stdout)
}

async function readLocal() {
  return (
    await runOrcaCli(['pair', '--mobile', '--address', '127.0.0.1', '--environment', 'local', '--json'])
  ).result
}

async function forceKillPid(pid) {
  if (process.platform !== 'win32' || !Number.isInteger(pid) || pid <= 0) {
    return
  }
  const sysRoot = isSafeWinDir(process.env.SystemRoot) ? process.env.SystemRoot.trim() : 'C:\\Windows'
  const taskkill = join(sysRoot, 'System32', 'taskkill.exe')
  if (!existsSync(taskkill)) {
    return
  }
  try {
    await promisify(execFile)(taskkill, ['/PID', String(pid), '/T', '/F'], {
      ...options,
      timeout: 3000,
      maxBuffer: 8192
    })
  } catch {
    // Process may have already exited.
  }
}

export function localOffer(result) {
  const port = /^ws:\/\/127\.0\.0\.1:([1-9]\d{0,4})\/?$/.exec(result?.endpoint)?.[1]
  const code = /^orca:\/\/pair\?code=([\w-]{1,4096})$/.exec(result?.pairingUrl)?.[1]
  if (!port || +port > 65535 || !code || result.available !== true || result.scope !== 'mobile') {
    throw new Error('Invalid local pairing')
  }
  const p = JSON.parse(Buffer.from(code, 'base64url').toString())
  if (
    p.v !== 2 ||
    p.scope !== 'mobile' ||
    p.endpoint !== result.endpoint ||
    'relay' in p ||
    typeof p.deviceToken !== 'string' ||
    !/^[a-f0-9]{48}$/.test(p.deviceToken) ||
    typeof p.publicKeyB64 !== 'string' ||
    !/^[A-Za-z0-9+/]{43}=$/.test(p.publicKeyB64) ||
    Buffer.from(p.publicKeyB64, 'base64').toString('base64') !== p.publicKeyB64 ||
    typeof p.pairedDeviceId !== 'string' ||
    !guid.test(p.pairedDeviceId)
  ) {
    throw new Error('Invalid mobile offer')
  }
  return {
    port,
    deviceToken: p.deviceToken,
    publicKeyB64: p.publicKeyB64,
    pairedDeviceId: p.pairedDeviceId
  }
}

export function tunnelHost(line, port) {
  const urls = stripVTControlCharacters(line).split(/[\s,]+/)
  for (const url of urls) {
    const match =
      /^https:\/\/([a-z0-9][a-z0-9-]{0,55}-([1-9]\d{0,4})\.[a-z0-9]{1,32}\.devtunnels\.ms)\/?$/.exec(
        url
      )
    if (match && match[2] === port) {
      return match[1]
    }
  }
  return null
}

export function payload(offer, host, config) {
  const { port, ...pair } = offer
  if (tunnelHost(`https://${host}`, port) !== host) {
    throw new Error('Wrong tunnel')
  }
  const mobile = { v: 2, scope: 'mobile', endpoint: `wss://${host}`, ...pair }
  if (config === null) {
    return `orca://pair?code=${Buffer.from(JSON.stringify(mobile)).toString('base64url')}`
  }
  const { clientId, tenantId } = config
  if (![clientId, tenantId].every((id) => typeof id === 'string' && guid.test(id))) {
    throw new Error('Invalid Entra IDs')
  }
  return `orca-devtunnel:v1:${JSON.stringify({ mobile, clientId, tenantId })}`
}

const signIn = '需要先在当前电脑登录微软账号，才能开启远程连接（仅电脑需要登录，手机无需登录）。'
function diagnostic(text) {
  const line = stripVTControlCharacters(text)
  if (/\b(?:access denied|forbidden|blocked by policy)\b/i.test(line)) {
    return '访问被拒绝，请停止并联系管理员。'
  }
  if (
    /\bnot (?:logged|signed) in\b|\bplease (?:log|sign) in\b|\bAADSTS\d*\b|\bre-?authenticate\b|\b(?:token|login|session) (?:has )?expired\b/i.test(
      line
    )
  ) {
    return signIn
  }
  if (/\b(?:unrecognized (?:command|option|argument)|unknown option)\b/i.test(line)) {
    return 'Dev Tunnels 参数不被当前版本识别，请更新到最新版本。'
  }
  if (/\b(?:address already in use|EADDRINUSE)\b/i.test(line)) {
    return '地址已被占用，请检查是否有重复的转发进程。'
  }
  if (/\b(?:rate limit exceeded|too many tunnels|tunnel limit)\b/i.test(line)) {
    return '账号可用通道配额已满，请清理不再使用的通道后重试。'
  }
  return null
}

const systemCodes = new Set([
  '5',
  '10013',
  '10048',
  '10054',
  '10060',
  '10061',
  '11001',
  '12002',
  '12007',
  '12029',
  '12175'
])
const hresults = new Set([
  '0x80070005',
  '0x80072ee2',
  '0x80072ee7',
  '0x80072efd',
  '0x80072f8f',
  '0x800b0109'
])

function hostDiagnostic(text) {
  const line = diagnosticFields(text)
  const known = diagnostic(line)
  const message = line.replace(/^(?:error|(?:System\.Net\.Http\.)?HttpRequestException):\s*/i, '')
  const http =
    /(?:^|\s)(?:HTTP(?:\/(?:1\.[01]|[23](?:\.0)?))?\s+|(?:HTTP status(?: code)?|response status code does not indicate success)(?:\s+|[:=]\s*))([45]\d{2})(?=\s|:\s|\.$|$)/i.exec(
      message
    )
  if (http && STATUS_CODES[http[1]]) {
    const code = Number(http[1])
    return `服务返回 HTTP ${code}。${known ?? '请向管理员反馈此状态码。'}`
  }
  const system =
    /(?:^|\s)(?:Win32|Windows|system|socket|WinHTTP) error(?: code)?(?:\s+|[:=]\s*)(\d{1,5})(?=\s|:\s|\.$|$)/i.exec(
      message
    )
  const exception =
    /(?:^|\s)(?:System\.(?:Net\.Sockets|ComponentModel)\.)?(?:SocketException|Win32Exception) \((\d{1,5})\)(?=:\s|$)/i.exec(
      message
    )
  const code = system?.[1] ?? exception?.[1]
  const advice = known ?? '请向管理员反馈此代码。'
  if (systemCodes.has(code)) {
    return `系统错误码 ${Number(code)}。${advice}`
  }
  const hresult = /(?:^|\s)HRESULT(?:\s+|[:=]\s*)(0x[\da-f]{8})(?=\s|:\s|\.$|$)/i
    .exec(message)?.[1]
    .toLowerCase()
  if (hresults.has(hresult)) {
    return `HRESULT ${hresult}。${advice}`
  }
  if (known) {
    return known
  }
  if (
    /\b(?:certificate (?:validation failed|has expired|verify failed|is invalid)|the remote certificate (?:was rejected|is invalid)|untrustedroot|cert_has_expired)\b|证书(?:验证失败|已过期|不受信任)/i.test(
      line
    )
  ) {
    return '证书验证失败，请联系管理员。'
  }
  if (
    /\b(?:(?:request|connection|operation) (?:has )?timed out|TimeoutException|ETIMEDOUT|(?:request|connection) timeout (?:expired|exceeded))\b|(?:请求|连接|操作)超时/i.test(
      line
    )
  ) {
    return '连接请求超时，原因未知。'
  }
  return null
}

function exitReason(code, signal) {
  if (Number.isInteger(code)) {
    return `退出码 ${code}`
  }
  return Object.hasOwn(constants.signals, signal) ? `信号 ${signal}` : '退出状态未知'
}

function isTunnelNotFound(error) {
  const text = stripVTControlCharacters(
    `${error?.stderr ?? ''}\n${error?.stdout ?? ''}\n${error?.message ?? ''}`
  )
  return /\b(?:tunnel not found|not found|404)\b/i.test(text)
}

export function parseSignedInAccount(output) {
  const text = stripVTControlCharacters(String(output ?? '')).trim()
  if (!text) {
    return null
  }
  const reason = diagnostic(text)
  if (reason) {
    return { error: reason }
  }
  if (/\b(?:not logged in|not signed in|logged out|signed out|no user|anonymous)\b/i.test(text)) {
    return { error: signIn }
  }
  const match =
    /(?:^|[\r\n])\s*(?:logged|signed)\s+in\s+as\s+([^\s.,;][^ \t\r\n]*?)(?:\s+using\s+([^.\r\n]+?))?\.?\s*(?:$|[\r\n])/im.exec(
      text
    )
  if (match) {
    const rawAccount = match[1].trim().replace(/\.+$/, '')
    const account =
      rawAccount && rawAccount.length <= 128 && redactSensitive(rawAccount) === rawAccount
        ? rawAccount
        : null
    const rawProvider = match[2]?.trim() || null
    const provider =
      rawProvider && rawProvider.length <= 64 && redactSensitive(rawProvider) === rawProvider
        ? rawProvider
        : null
    if (account) {
      return { signedIn: true, account, provider }
    }
  }
  try {
    const parsed = parseCliJson(text)
    if (
      typeof parsed?.status === 'string' &&
      /^logged\s+in$/i.test(parsed.status.trim()) &&
      typeof parsed?.username === 'string' &&
      parsed.username.trim()
    ) {
      const rawAccount = parsed.username.trim()
      const account =
        rawAccount.length <= 128 && redactSensitive(rawAccount) === rawAccount ? rawAccount : null
      const rawProvider = typeof parsed.provider === 'string' ? parsed.provider.trim() : null
      const provider =
        rawProvider && rawProvider.length <= 64 && redactSensitive(rawProvider) === rawProvider
          ? rawProvider
          : null
      if (account) {
        return { signedIn: true, account, provider }
      }
    }
  } catch {
    // Non-JSON text output is expected from `devtunnel user show`.
  }
  if (/^(?:logged|signed)\s+in\.?$/i.test(text)) {
    return { signedIn: true, account: null, provider: null }
  }
  return null
}

function resolveKnownTunnelId(info) {
  if (typeof info?.tunnelId !== 'string') {
    return null
  }
  const id = info.tunnelId.trim()
  if (!id) {
    return null
  }
  if (id.includes('.')) {
    return id
  }
  if (typeof info?.clusterId === 'string' && info.clusterId.trim()) {
    return `${id}.${info.clusterId.trim()}`
  }
  return null
}

function extractTunnelInfo(raw) {
  const parsed = parseCliJson(raw)
  const info =
    parsed?.tunnel && typeof parsed.tunnel === 'object' && !Array.isArray(parsed.tunnel)
      ? parsed.tunnel
      : parsed
  if (
    !info ||
    typeof info !== 'object' ||
    Array.isArray(info) ||
    typeof info.tunnelId !== 'string' ||
    !info.tunnelId.trim()
  ) {
    throw new Error('Invalid tunnel info')
  }
  return info
}

function checkAclEntries(entries, scopeLabel) {
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      return `${scopeLabel}的访问控制规则格式异常，为安全起见拒绝使用。请更换私有通道名称或点击「重置通道」。`
    }
    const type = typeof entry.type === 'string' ? entry.type.trim().toLowerCase() : ''
    if (!type) {
      return `${scopeLabel}存在未知访问控制规则，为安全起见拒绝使用。请更换私有通道名称或点击「重置通道」。`
    }
    if (entry.isDeny === true) {
      continue
    }
    if (type === 'anonymous') {
      return `${scopeLabel}已开启匿名访问，为安全起见拒绝使用。请更换私有通道名称或点击「重置通道」。`
    }
    if (
      type === 'org' ||
      type === 'organization' ||
      type === 'organizations' ||
      type === 'tenant' ||
      type === 'tenants'
    ) {
      return `${scopeLabel}已对组织或租户共享访问，为安全起见拒绝使用。请更换私有通道名称或点击「重置通道」。`
    }
    return `${scopeLabel}存在非仅本人的额外访问授权，为安全起见拒绝使用。请更换私有通道名称或点击「重置通道」。`
  }
  return null
}

export function verifyStrictPrivateAcl(info) {
  if (!info || typeof info !== 'object' || Array.isArray(info)) {
    return '无法读取通道访问控制信息，为安全起见拒绝使用。'
  }
  if (!Array.isArray(info.accessControl)) {
    return '无法确认通道访问控制列表，为安全起见拒绝使用。请更新 Dev Tunnels 工具或点击「重置通道」。'
  }
  const tunnelError = checkAclEntries(info.accessControl, '该通道')
  if (tunnelError) {
    return tunnelError
  }
  if (info.ports !== undefined) {
    if (!Array.isArray(info.ports)) {
      return '无法确认通道端口配置，为安全起见拒绝使用。请更新 Dev Tunnels 工具或点击「重置通道」。'
    }
    for (const entry of info.ports) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        return '通道端口配置格式异常，为安全起见拒绝使用。请点击「重置通道」。'
      }
      if (entry.accessControl === undefined || entry.accessControl === null) {
        continue
      }
      if (!Array.isArray(entry.accessControl)) {
        return '无法确认通道端口访问控制列表，为安全起见拒绝使用。请更新 Dev Tunnels 工具或点击「重置通道」。'
      }
      const num = Number(entry.portNumber)
      const label = Number.isInteger(num) && num >= 1 && num <= 65535 ? `端口 ${num}` : '通道端口'
      const portError = checkAclEntries(entry.accessControl, label)
      if (portError) {
        return portError
      }
    }
  }
  return null
}

export function verifyStrictPortShow(raw, expectedPort) {
  let portInfo
  try {
    const parsed = parseCliJson(raw)
    portInfo =
      parsed?.port && typeof parsed.port === 'object' && !Array.isArray(parsed.port)
        ? parsed.port
        : parsed
  } catch {
    return '无法读取通道端口安全信息，为安全起见拒绝使用。请尝试更新 Dev Tunnels 工具。'
  }
  if (!portInfo || typeof portInfo !== 'object' || Array.isArray(portInfo)) {
    return '无法读取通道端口安全信息，为安全起见拒绝使用。请尝试更新 Dev Tunnels 工具。'
  }
  const targetPort = Number(expectedPort)
  const actualPort = Number(portInfo.portNumber)
  if (!Number.isInteger(targetPort) || !Number.isInteger(actualPort) || actualPort !== targetPort) {
    return '无法核对通道端口编号，为安全起见拒绝使用。请重试或点击「重置通道」。'
  }
  const proto =
    typeof portInfo.protocol === 'string' ? portInfo.protocol.trim().toLowerCase() : ''
  if (proto !== 'http') {
    return `该通道端口 ${targetPort} 的协议不符合安全要求（须为 http），为安全起见拒绝启动。请更换通道名称或点击「重置通道」。`
  }
  if (!Array.isArray(portInfo.accessControl)) {
    return '无法确认通道端口访问控制列表，为安全起见拒绝使用。请更新 Dev Tunnels 工具或点击「重置通道」。'
  }
  return checkAclEntries(portInfo.accessControl, `端口 ${targetPort}`)
}

export function verifySinglePort(info, expectedPort, { allowEmpty = false } = {}) {
  if (!info || typeof info !== 'object' || Array.isArray(info) || !Array.isArray(info.ports)) {
    return {
      error: '无法确认该通道的端口配置，为安全起见拒绝启动。请更新 Dev Tunnels 工具或点击「重置通道」。'
    }
  }
  const targetPort = Number(expectedPort)
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    return { error: '本机端口无效，拒绝启动。' }
  }
  const extraPorts = []
  const matching = []
  for (const entry of info.ports) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      return { error: '通道端口配置格式异常，为安全起见拒绝启动。请点击「重置通道」。' }
    }
    const num = Number(entry.portNumber)
    if (!Number.isInteger(num) || num < 1 || num > 65535) {
      return { error: '通道包含无效端口号，为安全起见拒绝启动。请点击「重置通道」。' }
    }
    if (num === targetPort) {
      matching.push(entry)
    } else {
      extraPorts.push(num)
    }
  }
  if (extraPorts.length > 0) {
    const sorted = [...new Set(extraPorts)].sort((a, b) => a - b)
    return {
      error: `该固定通道包含其他转发端口（${sorted.join('、')}），为安全起见拒绝启动。请更换通道名称或点击「重置通道」。`
    }
  }
  if (matching.length === 0) {
    if (allowEmpty) {
      return { ok: true, needsPortCreate: true }
    }
    return {
      error: '无法确认本机端口已安全配置到该通道，为安全起见拒绝启动。请重试或点击「重置通道」。'
    }
  }
  if (matching.length > 1) {
    return { error: '该通道存在重复端口配置，为安全起见拒绝启动。请点击「重置通道」。' }
  }
  const proto =
    typeof matching[0].protocol === 'string' ? matching[0].protocol.trim().toLowerCase() : ''
  if (proto !== 'http') {
    return {
      error: `该通道端口 ${targetPort} 的协议不符合安全要求（须为 http），为安全起见拒绝启动。请更换通道名称或点击「重置通道」。`
    }
  }
  return { ok: true, needsPortCreate: false }
}

function isPermanentOrSecurityError(message) {
  if (typeof message !== 'string') {
    return false
  }
  return /访问被拒绝|配额已满|参数不被当前版本识别|地址已被占用|找不到 Dev Tunnels 工具|请安装微软 Dev Tunnels CLI|请将官方 orca\.exe|安全起见|访问控制|匿名访问|组织或租户|额外访问授权|其他转发端口|协议不符合|已被外部删除|未找到该固定通道/.test(
    message
  )
}

export function controller(
  read = readLocal,
  launch = (port, tunnelName) =>
    spawn(
      executable('devtunnel.exe'),
      tunnelName ? ['host', tunnelName] : ['host', '-p', port, '--protocol', 'http'],
      {
        ...options,
        stdio: ['ignore', 'pipe', 'pipe']
      }
    ),
  run = cli,
  orcaCli = runOrcaCli,
  killPid = forceKillPid,
  {
    settingsPath = null,
    onChange = () => {},
    livenessIntervalMs = DEFAULT_PRIMARY_LIVENESS_INTERVAL_MS,
    zombieGraceMs = DEFAULT_PRIMARY_ZOMBIE_GRACE_MS,
    stableResetMs = DEFAULT_PRIMARY_STABLE_RESET_MS,
    backoffMs = DEFAULT_PRIMARY_BACKOFF_MS,
    maxConsecutiveRestarts = DEFAULT_PRIMARY_MAX_CONSECUTIVE_RESTARTS
  } = {}
) {
  let state = '未开启'
  let running
  let epoch = 0
  let recoveryGen = 0
  let failure
  let busy = false
  let reconnecting = false
  let reconnectTarget = null
  let recovering = false
  let reconnectTimer = null
  let stableTimer = null
  let livenessTimer = null
  let livenessInFlight = false
  let consecutiveRestarts = 0
  let lastRecoveryAt = null
  let lastRecoveryReason = null
  let signedInAccount = null
  let signedInProvider = null
  let primarySettings = settingsPath
    ? loadPrimarySettings(settingsPath)
    : { autoStart: false, namedTunnel: null }
  const suggestedTunnelName = defaultTunnelName(computer)
  const runningState = (session) => (session?.named ? '运行中' : '运行中（临时连接）')
  const notify = () => {
    try {
      onChange()
    } catch {
      // Never allow observer errors to break tunnel control.
    }
  }
  const reloadPrimarySettings = () => {
    if (settingsPath) {
      primarySettings = loadPrimarySettings(settingsPath)
    }
    return { ...primarySettings }
  }
  function clearWatchdogTimers({ keepReconnect = false } = {}) {
    clearInterval(livenessTimer)
    livenessTimer = null
    clearTimeout(stableTimer)
    stableTimer = null
    if (!keepReconnect) {
      clearTimeout(reconnectTimer)
      reconnectTimer = null
      reconnecting = false
      reconnectTarget = null
    }
  }
  function cancelPendingReconnect({ resetCounter = false } = {}) {
    if (reconnecting || recovering || reconnectTimer) {
      recoveryGen++
      clearTimeout(reconnectTimer)
      reconnectTimer = null
      reconnecting = false
      reconnectTarget = null
      recovering = false
    }
    if (resetCounter) {
      consecutiveRestarts = 0
    }
  }
  const status = () => {
    const host = running?.host ?? null
    const tunnelId = host
      ? (running.tunnelId ?? (running.named ? `${running.named}.${host.split('.')[1]}` : null))
      : null
    const isLoginNeeded = failure?.includes(signIn) ?? false
    const isRunningHost = Boolean(host && !running.stopping && !running.exited && !running.recovering)
    const isReconnecting = !isLoginNeeded && !failure && !isRunningHost && (reconnecting || recovering)
    const statusKind = isLoginNeeded
      ? 'auth_required'
      : failure
        ? 'error'
        : isReconnecting
          ? 'reconnecting'
          : isRunningHost
            ? 'running'
            : busy || !!running
              ? 'starting'
              : 'stopped'
    return {
      statusKind,
      mode: running
        ? running.named
          ? 'named'
          : 'ephemeral'
        : isReconnecting && reconnectTarget
          ? 'named'
          : null,
      state: failure ?? state,
      login: isLoginNeeded,
      busy: busy || !!running?.stopping || !!running?.exited,
      sessionId: isRunningHost ? running.id : null,
      active: !!running,
      computer,
      defaultTunnelName: suggestedTunnelName,
      namedTunnel: running?.named ?? (isReconnecting ? reconnectTarget : null),
      savedNamedTunnel: primarySettings.namedTunnel,
      autoStart: primarySettings.autoStart,
      tunnelUrl: isRunningHost ? `https://${host}` : null,
      tunnelId: isRunningHost ? tunnelId : null,
      tokenExpiresAt: isRunningHost ? (running.tokenExpiresAt ?? null) : null,
      signedInAccount,
      signedInProvider,
      securityVerified: !!(isRunningHost && running?.verified),
      consecutiveRestarts,
      lastRecoveryAt,
      lastRecoveryReason
    }
  }
  function fail(message) {
    failure ??= message
  }
  function stopSession(cancel = true, clearFailure = cancel) {
    if (cancel) {
      epoch++
      recoveryGen++
      clearWatchdogTimers()
      recovering = false
      if (clearFailure) {
        consecutiveRestarts = 0
      }
    } else {
      clearWatchdogTimers({ keepReconnect: reconnecting || recovering })
    }
    if (clearFailure) {
      failure = undefined
    }
    const session = running
    if (!session) {
      if (clearFailure && !reconnecting && !recovering) {
        state = '未开启'
      }
      return status()
    }
    if (cancel) {
      session.recovering = false
    }
    if (session.exited) {
      if (clearFailure) {
        session.stopping = true
        if (!session.recovering) {
          state = '未开启'
        }
      }
      return status()
    }
    if (session.stopping) {
      return status()
    }
    clearTimeout(session.timer)
    session.ready?.()
    session.readyTunnel?.()
    session.host = null
    session.tunnelId = null
    session.tokenExpiresAt = null
    session.verified = false
    session.stopping = true
    if (session.child) {
      if (!session.recovering) {
        state = '正在停止…'
      }
      try {
        if (!session.child.kill() && running === session) {
          if (Number.isInteger(session.child.pid) && session.child.pid > 0) {
            void killPid(session.child.pid)
          } else {
            throw new Error('Stop failed')
          }
        }
      } catch {
        if (Number.isInteger(session.child.pid) && session.child.pid > 0) {
          void killPid(session.child.pid)
        } else {
          session.stopping = false
          failure = `${failure ?? ''}停止失败，请检查任务管理器。`
        }
      }
    } else {
      running = undefined
      if (!session.recovering) {
        state = '未开启'
      }
      session.resolveClosed?.()
    }
    return status()
  }
  async function stopAndWait(clearFailure = true) {
    const prev = running
    if (!prev) {
      return
    }
    stopSession(false, clearFailure)
    let timer
    await Promise.race([
      prev.closedPromise,
      new Promise((resolve) => {
        timer = setTimeout(resolve, 2500)
      })
    ])
    clearTimeout(timer)
    if (running === prev && Number.isInteger(prev.child?.pid) && prev.child.pid > 0) {
      await killPid(prev.child.pid)
      await Promise.race([
        prev.closedPromise,
        new Promise((resolve) => {
          timer = setTimeout(resolve, 2500)
        })
      ])
      clearTimeout(timer)
    }
  }
  async function failClosedWatchdogStop(errorMessage, { clearSignedIn = false } = {}) {
    recoveryGen++
    clearWatchdogTimers()
    recovering = false
    consecutiveRestarts = 0
    if (clearSignedIn) {
      signedInAccount = null
      signedInProvider = null
    }
    fail(errorMessage)
    if (running) {
      running.recovering = false
      await stopAndWait(false)
    }
    notify()
  }
  function startStableResetTimer(session) {
    clearTimeout(stableTimer)
    if (stableResetMs <= 0) {
      consecutiveRestarts = 0
      return
    }
    stableTimer = setTimeout(() => {
      stableTimer = null
      if (running === session && session.host && !session.stopping && !session.recovering) {
        consecutiveRestarts = 0
      }
    }, stableResetMs)
    stableTimer.unref?.()
  }
  function startLivenessLoop(session) {
    clearInterval(livenessTimer)
    if (livenessIntervalMs <= 0) {
      return
    }
    livenessTimer = setInterval(() => {
      void runLivenessTick(session)
    }, livenessIntervalMs)
    livenessTimer.unref?.()
  }
  async function runLivenessTick(session) {
    if (
      running !== session ||
      !session.host ||
      !session.named ||
      session.stopping ||
      session.recovering ||
      busy ||
      livenessInFlight
    ) {
      return
    }
    livenessInFlight = true
    const myGen = recoveryGen
    try {
      const target = session.tunnelId ?? session.named
      let showRaw
      try {
        showRaw = await run(['show', target, '--json'])
      } catch (error) {
        if (
          myGen !== recoveryGen ||
          running !== session ||
          session.stopping ||
          session.recovering
        ) {
          return
        }
        if (isTunnelNotFound(error)) {
          await failClosedWatchdogStop(
            '该固定通道已被外部删除或不存在，已停止连接。请重新点击「开启并生成连接码」。'
          )
          return
        }
        const rawErr = `${error?.stderr ?? ''}\n${error?.stdout ?? ''}\n${error?.message ?? ''}`
        const diag = diagnostic(rawErr)
        if (diag?.includes(signIn) || isAuthExpiryOutput(rawErr)) {
          await failClosedWatchdogStop(signIn, { clearSignedIn: true })
          return
        }
        if (isHostTokenRefreshFailure(rawErr)) {
          await recoverNamed(session.named, myGen, '通道令牌刷新失效，正在自动恢复…', { session })
        }
        return
      }
      if (
        myGen !== recoveryGen ||
        running !== session ||
        session.stopping ||
        session.recovering
      ) {
        return
      }
      let info
      try {
        info = extractTunnelInfo(showRaw)
      } catch {
        return
      }
      const aclError = verifyStrictPrivateAcl(info)
      if (aclError) {
        await failClosedWatchdogStop(aclError)
        return
      }
      const portCheck = verifySinglePort(info, session.port, { allowEmpty: false })
      if (portCheck.error) {
        await failClosedWatchdogStop(portCheck.error)
        return
      }
      const hostCount = extractHostConnections(info)
      if (hostCount === 0 && session.startedAt > 0 && Date.now() - session.startedAt >= zombieGraceMs) {
        session.zeroHostChecks++
        if (session.zeroHostChecks >= 2) {
          await recoverNamed(session.named, myGen, '宿主机云端连接已断开，正在自动恢复…', {
            session
          })
        }
      } else if (hostCount !== null && hostCount > 0) {
        session.zeroHostChecks = 0
      }
    } finally {
      livenessInFlight = false
    }
  }
  function scheduleNamedReconnect(targetName, myGen, reason) {
    if (myGen !== recoveryGen) {
      return
    }
    if (consecutiveRestarts >= maxConsecutiveRestarts) {
      clearWatchdogTimers()
      recovering = false
      fail(
        `固定通道连续自动重连 ${maxConsecutiveRestarts} 次均未恢复，请检查网络或登录状态后点击「直接开启」或「刷新连接码」重试。`
      )
      notify()
      return
    }
    const idx = Math.min(consecutiveRestarts, backoffMs.length - 1)
    const delay = backoffMs[idx]
    consecutiveRestarts++
    lastRecoveryAt = Date.now()
    lastRecoveryReason = redactSensitive(reason)
    failure = undefined
    reconnecting = true
    reconnectTarget = targetName
    const seconds = Math.max(1, Math.round(delay / 1000))
    state = `连接已断开，${seconds} 秒后自动重连（第 ${consecutiveRestarts}/${maxConsecutiveRestarts} 次）…`
    notify()

    clearTimeout(reconnectTimer)
    const fire = () => {
      reconnectTimer = null
      if (myGen !== recoveryGen) {
        return
      }
      if (busy || running) {
        reconnectTimer = setTimeout(fire, 50)
        reconnectTimer.unref?.()
        return
      }
      void runAutoRestartNamed(targetName, myGen)
    }
    reconnectTimer = setTimeout(fire, delay)
    reconnectTimer.unref?.()
  }
  async function runAutoRestartNamed(targetName, myGen) {
    if (myGen !== recoveryGen) {
      return
    }
    reconnecting = true
    reconnectTarget = targetName
    failure = undefined
    state = `正在第 ${consecutiveRestarts} 次自动重连…`
    notify()
    const res = await exclusive(
      () => namedFlow(targetName, { showQr: false, isAutoRestart: true }),
      true,
      { isAutoRestart: true }
    )
    if (myGen !== recoveryGen) {
      return
    }
    if (!res?.error) {
      reconnecting = false
      reconnectTarget = null
      failure = undefined
      notify()
      return
    }
    if (res.retryable && !res.login && !res.error.includes(signIn)) {
      scheduleNamedReconnect(targetName, myGen, res.error)
      return
    }
    clearWatchdogTimers()
    recovering = false
    consecutiveRestarts = 0
    fail(res.error)
    notify()
  }
  async function recoverNamed(targetName, myGen, reason, { session = null, statusText = reason } = {}) {
    if (myGen !== recoveryGen) {
      return
    }
    if (session) {
      if (running !== session || !session.named || session.stopping || session.recovering) {
        return
      }
      session.recovering = true
      clearWatchdogTimers({ keepReconnect: true })
    }
    recovering = true
    reconnecting = true
    reconnectTarget = targetName
    failure = undefined
    state = statusText
    if (session) {
      notify()
    }
    try {
      if (session) {
        await stopAndWait(true)
        if (myGen !== recoveryGen) {
          return
        }
      }
      const authError = await ensureCliSignedIn({ preserveState: true })
      if (myGen !== recoveryGen) {
        return
      }
      if (authError) {
        if (authError.includes(signIn) || isPermanentOrSecurityError(authError)) {
          clearWatchdogTimers()
          recovering = false
          consecutiveRestarts = 0
          fail(authError)
          notify()
          return
        }
        recovering = false
        scheduleNamedReconnect(targetName, myGen, authError)
        return
      }
      recovering = false
      scheduleNamedReconnect(targetName, myGen, reason)
    } finally {
      if (myGen === recoveryGen) {
        recovering = false
      }
    }
  }
  async function startHost(tunnelName = null, initialTunnelId = null, { verified = false } = {}) {
    if (running) {
      return status()
    }
    const session = {
      id: randomUUID(),
      phase: '建立连接时',
      named: tunnelName,
      tunnelId: initialTunnelId,
      tokenExpiresAt: null,
      verified,
      startedAt: 0,
      wasReady: false,
      zeroHostChecks: 0,
      recovering: false,
      sawAuthExpiry: false
    }
    session.started = new Promise((resolve) => {
      session.ready = resolve
    })
    session.tunnelReady = new Promise((resolve) => {
      session.readyTunnel = resolve
    })
    session.closedPromise = new Promise((resolve) => {
      session.resolveClosed = resolve
    })
    running = session
    if (!reconnecting) {
      state = '正在开启远程连接…'
    }
    try {
      const { port } = localOffer(await read())
      if (running !== session) {
        session.resolveClosed()
        return status()
      }
      session.port = port
      if (!reconnecting) {
        state = '正在开启远程连接…'
      }
      const child = (session.child = tunnelName ? launch(port, tunnelName) : launch(port))
      child.on('error', (error) => {
        if (running !== session || session.stopping || session.exited) {
          return
        }
        clearTimeout(session.timer)
        session.host = null
        session.tunnelId = null
        session.tokenExpiresAt = null
        session.ready()
        session.readyTunnel()
        fail(
          `远程连接在${session.phase}启动失败：${error.code === 'ENOENT' ? '找不到 Dev Tunnels 工具，请检查 PATH。' : '原因未知，请检查 Dev Tunnels 是否可运行。'}`
        )
        if (!child.pid) {
          running = undefined
          session.resolveClosed()
        } else {
          stopSession(false, false)
        }
      })
      const flush = []
      function exited(code, signal) {
        if (running !== session || session.exited) {
          return
        }
        clearTimeout(session.timer)
        session.exited = exitReason(code, signal)
        session.host = null
        session.tokenExpiresAt = null
        if (!session.stopping && !session.recovering && !failure) {
          state = `远程连接在${session.phase}中断（${session.exited}），正在检查原因…`
          session.closed = new Promise((resolve) => {
            session.finish = resolve
          })
        }
      }
      child.once('exit', exited)
      child.once('close', (code, signal) => {
        if (running !== session) {
          return
        }
        exited(code, signal)
        for (const finish of flush) {
          finish()
        }
        clearInterval(livenessTimer)
        livenessTimer = null
        clearTimeout(stableTimer)
        stableTimer = null
        session.ready()
        session.readyTunnel()
        session.finish?.()
        running = undefined
        if (session.stopping) {
          if (!session.recovering) {
            state = '未开启'
          }
        } else if (session.recovering) {
          // Recovery coroutine owns state transitions and restart scheduling.
        } else if (session.named && session.wasReady && !busy) {
          const fallback = session.hasOutput ? '有输出，但未识别错误类型' : '未收到有效输出'
          const exitMsg = `远程连接在${session.phase}中断（${session.exited}）。${session.reason ?? `${fallback}，原因未知。`}`
          if (session.reason?.includes(signIn) || session.sawAuthExpiry) {
            clearWatchdogTimers()
            consecutiveRestarts = 0
            fail(session.reason?.includes(signIn) ? exitMsg : signIn)
          } else if (isPermanentOrSecurityError(session.reason)) {
            clearWatchdogTimers()
            consecutiveRestarts = 0
            fail(exitMsg)
          } else {
            void recoverNamed(session.named, recoveryGen, exitMsg, {
              statusText: '连接已断开，正在检查登录状态…'
            })
          }
        } else {
          const fallback = session.hasOutput ? '有输出，但未识别错误类型' : '未收到有效输出'
          fail(
            `远程连接在${session.phase}中断（${session.exited}）。${session.reason ?? `${fallback}，原因未知。`}`
          )
        }
        session.resolveClosed()
        notify()
      })
      const tails = []
      session.timer = setTimeout(() => {
        if (running === session && !session.host) {
          for (const reason of tails) {
            session.reason ??= reason()
          }
          fail(
            `远程连接超时（45 秒）。${session.reason ?? '未获得可用连接地址，请检查网络或 Dev Tunnels 版本。'}`
          )
          stopSession(false, false)
        }
      }, 45000)
      for (const stream of [child.stdout, child.stderr]) {
        const decoder = new StringDecoder('utf8')
        let tail = ''
        tails.push(() => hostDiagnostic(stripVTControlCharacters(tail).trim()))
        function consume(line) {
          const text = stripVTControlCharacters(line).trim()
          if (/[^\p{C}\s\uFFFD]/u.test(text)) {
            session.hasOutput = true
            session.reason ??= hostDiagnostic(text)
            if (isAuthExpiryOutput(text)) {
              session.sawAuthExpiry = true
            }
          }
          if (session.exited) {
            return
          }
          if (!session.tunnelId || session.tunnelId === initialTunnelId) {
            const target = tunnelTarget(line)
            if (target) {
              session.tunnelId = target
              session.readyTunnel()
            }
          }
          if (session.host) {
            if (
              session.named &&
              !session.stopping &&
              !session.recovering &&
              running === session &&
              (isHostTokenRefreshFailure(text) || isAuthExpiryOutput(text))
            ) {
              const reason = isHostTokenRefreshFailure(text)
                ? '通道令牌刷新失效（Unauthorized），正在自动重连…'
                : '检测到登录或令牌失效，正在检查登录状态…'
              void recoverNamed(session.named, recoveryGen, reason, { session })
            }
            return
          }
          const host = tunnelHost(line, port)
          if (host) {
            clearTimeout(session.timer)
            session.host = host
            session.wasReady = true
            session.startedAt = Date.now()
            session.zeroHostChecks = 0
            session.phase = '连接建立后'
            session.ready()
            state = runningState(session)
            if (session.named) {
              startStableResetTimer(session)
              startLivenessLoop(session)
            }
            notify()
          }
        }
        function finish() {
          tail = boundedLine(tail, decoder.end())
          if (tail && running === session && !session.stopping) {
            consume(tail)
          }
          tail = ''
        }
        flush.push(finish)
        stream.once('end', finish)
        stream.on('data', (chunk) => {
          if (session.stopping || running !== session) {
            return
          }
          const text = typeof chunk === 'string' ? chunk : decoder.write(chunk)
          let start = 0
          for (const newline of text.matchAll(/[\r\n]/g)) {
            consume(boundedLine(tail, text.slice(start, newline.index)))
            tail = ''
            start = newline.index + 1
          }
          tail = boundedLine(tail, text.slice(start))
        })
      }
    } catch {
      session.ready()
      session.readyTunnel()
      if (running === session) {
        running = undefined
        fail(
          session.port
            ? '无法启动远程连接，请检查 Dev Tunnels 工具与 PATH。'
            : '无法读取本机手机配对，请检查 Orca 权限和端口。'
        )
        session.resolveClosed()
      }
    }
    return status()
  }
  async function start() {
    if (busy || running) {
      return status()
    }
    cancelPendingReconnect({ resetCounter: true })
    failure = undefined
    return startHost()
  }
  async function code(config) {
    const session = running
    if (!session?.host) {
      return { error: '请先开启远程连接。', transient: true }
    }
    try {
      const offer = localOffer(await read())
      if (running !== session || !session.host || session.port !== offer.port) {
        return { error: '隧道或端口已变化，请重新开启。', transient: true }
      }
      const text = payload(offer, session.host, config)
      const { size, data } = qr.create(text, {
        errorCorrectionLevel: 'M'
      }).modules
      session.phase = '生成配对码后'
      state = runningState(session)
      return { size, bits: data.join(''), sessionId: session.id, pairingCode: text }
    } catch {
      return { error: '无法生成连接码，请检查本机配对状态和填写的账号 ID 格式。', transient: true }
    }
  }
  async function exclusive(action, ownsHost = false, { isAutoRestart = false, cancelsReconnect = false } = {}) {
    if (busy || running?.stopping || running?.exited) {
      return { error: '正在处理连接请求，请稍候。' }
    }
    if (cancelsReconnect && !isAutoRestart) {
      cancelPendingReconnect({ resetCounter: true })
    }
    busy = true
    const initialSession = running
    if (!initialSession?.host) {
      failure = undefined
    }
    notify()
    const before = epoch
    try {
      const result = await action()
      if (running?.closed) {
        await running.closed
      }
      if (before !== epoch && !failure) {
        return { error: '已停止' }
      }
      if (result.transient && !failure) {
        return { error: result.error, login: false }
      }
      if (isAutoRestart && (failure || result.error)) {
        const errMsg = failure ?? result.error
        if (ownsHost && running && running !== initialSession && before === epoch) {
          stopSession(false, false)
        }
        const isLogin = errMsg.includes(signIn)
        const retryable =
          !isLogin && !result.nonRetryable && !isPermanentOrSecurityError(errMsg)
        if (retryable) {
          failure = undefined
          return { error: errMsg, login: false, retryable: true }
        }
        fail(errMsg)
        return { error: failure, login: isLogin, retryable: false }
      }
      if (failure || result.error) {
        fail(result.error)
        if (ownsHost && running && running !== initialSession && before === epoch) {
          stopSession(false, false)
        }
        return { error: failure, login: failure.includes(signIn) }
      }
      failure = undefined
      return result
    } finally {
      busy = false
      notify()
    }
  }
  async function ensureCliSignedIn({ preserveState = false } = {}) {
    if (!running?.host && !preserveState) {
      state = '正在开启远程连接…'
    }
    if (run === cli) {
      try {
        executable('devtunnel.exe')
      } catch {
        return '请安装微软 Dev Tunnels CLI 并将 devtunnel.exe 加入 PATH，重启 Orca。'
      }
      try {
        executable('orca.exe')
      } catch {
        return '请将官方 orca.exe CLI 加入 PATH，重启 Orca。'
      }
    }
    try {
      const output = await run(['user', 'show'])
      const parsed = parseSignedInAccount(output)
      if (!parsed || parsed.error) {
        signedInAccount = null
        signedInProvider = null
        return parsed?.error ?? '未读取到当前电脑的微软登录状态，请稍后重试或重新登录。'
      }
      signedInAccount = parsed.account
      signedInProvider = parsed.provider
    } catch (error) {
      const reason = diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`)
      if (reason?.includes(signIn)) {
        signedInAccount = null
        signedInProvider = null
      }
      return reason ?? '无法确认当前电脑的微软登录状态，原因未知，请稍后重试。'
    }
    return null
  }
  async function inspectAndVerifyTunnel(targetOrName, port, { allowEmpty = false } = {}) {
    let showRaw
    try {
      showRaw = await run(['show', targetOrName, '--json'])
    } catch (error) {
      if (isTunnelNotFound(error)) {
        return { notFound: true }
      }
      return {
        error:
          diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
          '无法查询通道信息，原因未知，请检查 Dev Tunnels 版本与登录状态。'
      }
    }
    let info
    try {
      info = extractTunnelInfo(showRaw)
    } catch {
      return { error: '无法读取通道安全信息，为安全起见拒绝使用。请尝试更新 Dev Tunnels 工具。' }
    }
    const aclError = verifyStrictPrivateAcl(info)
    if (aclError) {
      return { error: aclError }
    }
    const portCheck = verifySinglePort(info, port, { allowEmpty })
    if (portCheck.error) {
      return { error: portCheck.error }
    }
    if (!portCheck.needsPortCreate) {
      let portRaw
      try {
        portRaw = await run(['port', 'show', targetOrName, '-p', String(port), '--json'])
      } catch (error) {
        return {
          error:
            diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
            '无法查询通道端口访问控制信息，为安全起见拒绝使用。请检查 Dev Tunnels 版本与登录状态。'
        }
      }
      const portShowError = verifyStrictPortShow(portRaw, port)
      if (portShowError) {
        return { error: portShowError }
      }
    }
    return { info, needsPortCreate: !!portCheck.needsPortCreate }
  }
  async function mintConnectQr(session, target) {
    const host = session.host
    session.phase = '获取连接口令时'
    let raw
    try {
      raw = await run(['token', target, '--scopes', 'connect', '--json'])
    } catch (error) {
      return {
        error:
          diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
          '获取连接码失败，原因未知，请检查 Dev Tunnels 版本与账号权限。'
      }
    }
    if (running !== session || !session.host) {
      return { error: '连接已停止' }
    }
    let token
    try {
      token = extractToken(raw)
    } catch {
      return { error: '无法读取连接码结果，请检查 Dev Tunnels 版本与账号权限。' }
    }
    session.phase = '核对本机端口时'
    const offer = localOffer(await read())
    if (running !== session || host !== session.host || session.port !== offer.port) {
      return { error: '本机端口或连接已变化，请停止后重试。' }
    }
    let claims
    let text
    try {
      claims = connectTokenClaims(offer, host, token, target)
      text = connectPayload(offer, host, token, target)
    } catch {
      return { error: '无法核对连接码的有效期或通道权限，请检查组织策略。' }
    }
    const tokenExpiresAt = claims.exp * 1000
    try {
      const { size, data } = qr.create(text, { errorCorrectionLevel: 'L' }).modules
      session.tokenExpiresAt = tokenExpiresAt
      session.phase = '生成配对码后'
      state = runningState(session)
      return {
        sessionId: session.id,
        size,
        bits: data.join(''),
        pairingCode: text,
        tokenExpiresAt
      }
    } catch {
      return { error: '连接信息过长，无法安全生成二维码。' }
    }
  }
  async function connect(input = {}) {
    const stopAndSwitch = !!input?.stopAndSwitch
    if (running && running.named) {
      if (!stopAndSwitch) {
        return { error: '当前正在运行固定连接，请先停止后再切换。', transient: true }
      }
      await stopAndWait()
    }
    const before = epoch
    try {
      const authError = await ensureCliSignedIn()
      if (authError) {
        return { error: authError }
      }
      if (epoch !== before || failure || running?.exited) {
        return { error: '已取消' }
      }
      if (!running) {
        await startHost()
      }
      const session = running
      if (!session || session.stopping) {
        return { error: '请检查本机 Orca 手机配对权限和端口。' }
      }
      await session.started
      if (!session.host || running !== session) {
        return { error: state }
      }
      if (!session.tunnelId) {
        let waitTimer
        await Promise.race([
          session.tunnelReady,
          new Promise((resolve) => {
            waitTimer = setTimeout(resolve, 3000)
          })
        ])
        clearTimeout(waitTimer)
      }
      if (!session.host || running !== session) {
        return { error: state }
      }
      const host = session.host
      const [label, cluster] = host.split('.')
      const fallbackTarget = `${label.slice(0, -session.port.length - 1)}.${cluster}`
      const target = session.tunnelId ?? fallbackTarget
      const verified = await inspectAndVerifyTunnel(target, session.port, { allowEmpty: false })
      if (!session.host || running !== session) {
        return { error: state }
      }
      if (verified.error || verified.notFound) {
        stopSession(false, false)
        return { error: verified.error ?? '无法确认临时通道的安全配置，已停止连接。' }
      }
      session.verified = true
      return await mintConnectQr(session, target)
    } catch {
      return { error: '无法确认本机 Orca 配对，请检查本机权限后重试。' }
    }
  }
  async function startFreshNamed(name, before, { isAutoRestart = false } = {}) {
    const authError = await ensureCliSignedIn({ preserveState: isAutoRestart })
    if (authError) {
      return { error: authError }
    }
    if (epoch !== before || failure || running?.exited) {
      return { error: '已取消' }
    }
    if (!isAutoRestart) {
      state = '正在开启远程连接…'
    }
    const { port } = localOffer(await read())
    if (epoch !== before || failure) {
      return { error: '已取消' }
    }
    let verified = await inspectAndVerifyTunnel(name, port, { allowEmpty: true })
    if (epoch !== before || failure) {
      return { error: '已取消' }
    }
    if (verified.error) {
      return { error: verified.error }
    }
    if (verified.notFound) {
      if (isAutoRestart) {
        return {
          error: '未找到该固定通道（可能已被外部删除），已停止自动重连。请重新点击「开启并生成连接码」。',
          nonRetryable: true
        }
      }
      let createRaw
      try {
        createRaw = await run(['create', name, '--expiration', '30d', '--json'])
      } catch (error) {
        return {
          error:
            diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
            '创建固定通道失败，原因未知，请检查通道名称与账号配额。'
        }
      }
      try {
        extractTunnelInfo(createRaw)
      } catch {
        return { error: '无法读取新建通道的结果，请尝试更新 Dev Tunnels 工具。' }
      }
      if (epoch !== before || failure) {
        return { error: '已取消' }
      }
    }
    const needsPostSetupVerify = !!(verified.notFound || verified.needsPortCreate)
    if (needsPostSetupVerify) {
      try {
        await run(['port', 'create', name, '-p', port, '--protocol', 'http', '--json'])
      } catch (error) {
        return {
          error:
            diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
            '为固定通道配置本地端口失败，原因未知，请检查 Dev Tunnels 版本与权限。'
        }
      }
      if (epoch !== before || failure) {
        return { error: '已取消' }
      }
      verified = await inspectAndVerifyTunnel(name, port, { allowEmpty: false })
      if (verified.error || verified.notFound) {
        return {
          error:
            verified.error ??
            '通道初始化后安全核验未通过，为安全起见拒绝启动。请重试或点击「重置通道」。'
        }
      }
    }
    if (epoch !== before || failure) {
      return { error: '已取消' }
    }
    await startHost(name, resolveKnownTunnelId(verified.info), { verified: true })
    return { ok: true }
  }
  async function waitForSessionReady(session) {
    if (!session || session.stopping) {
      return { error: '请检查本机 Orca 手机配对权限和端口。' }
    }
    await session.started
    if (!session.host || running !== session) {
      return { error: state }
    }
    if (!session.tunnelId) {
      let waitTimer
      await Promise.race([
        session.tunnelReady,
        new Promise((resolve) => {
          waitTimer = setTimeout(resolve, 3000)
        })
      ])
      clearTimeout(waitTimer)
    }
    if (!session.host || running !== session) {
      return { error: state }
    }
    return { ok: true }
  }
  async function namedFlow(
    rawName,
    { showQr = true, stopAndSwitch = false, isAutoRestart = false } = {}
  ) {
    let name
    try {
      name = validateTunnelName(rawName)
    } catch {
      return {
        error: '通道名称无效：仅支持 3-50 位小写字母、数字和连字符，且须以字母或数字开头和结尾。',
        transient: true
      }
    }
    if (running && running.named !== name) {
      if (!stopAndSwitch) {
        return {
          error: running.named
            ? '当前正在运行另一个固定连接，请先停止后再切换。'
            : '当前正在运行临时连接，请先停止后再切换。',
          transient: true
        }
      }
      await stopAndWait()
    }
    const nextSavedName =
      primarySettings.namedTunnel === null && name === suggestedTunnelName ? null : name
    if (nextSavedName !== primarySettings.namedTunnel) {
      const next = { ...primarySettings, namedTunnel: nextSavedName }
      primarySettings = next
      if (settingsPath) {
        try {
          savePrimarySettings(settingsPath, next)
        } catch {
          // Best-effort persistence; never fail tunnel startup on settings write error.
        }
      }
      notify()
    }
    const before = epoch
    let freshlyVerified = false
    try {
      if (!running) {
        const started = await startFreshNamed(name, before, { isAutoRestart })
        if (started.error) {
          return started
        }
        freshlyVerified = true
      }
      let session = running
      const ready = await waitForSessionReady(session)
      if (ready.error) {
        return ready
      }
      if (!freshlyVerified) {
        const recheck = await inspectAndVerifyTunnel(name, session.port, { allowEmpty: false })
        if (!session.host || running !== session) {
          return { error: state }
        }
        if (recheck.error || recheck.notFound) {
          stopSession(false, false)
          return {
            error: recheck.error ?? '固定通道安全状态已变化，已停止连接，请重置通道后重试。'
          }
        }
        const hostConns = extractHostConnections(recheck.info)
        const isZombie =
          hostConns === 0 &&
          session.startedAt > 0 &&
          Date.now() - session.startedAt >= zombieGraceMs
        if (isZombie) {
          state = '检测到通道假死，正在自动重启…'
          notify()
          await stopAndWait(true)
          if (epoch !== before || failure) {
            return { error: '已取消' }
          }
          const restarted = await startFreshNamed(name, before, { isAutoRestart: false })
          if (restarted.error) {
            return restarted
          }
          session = running
          const readyAfterHeal = await waitForSessionReady(session)
          if (readyAfterHeal.error) {
            return readyAfterHeal
          }
        } else {
          session.verified = true
        }
      }
      const host = session.host
      const cluster = host.split('.')[1]
      const target = session.tunnelId ?? `${name}.${cluster}`
      const base = {
        sessionId: session.id,
        tunnelUrl: `https://${host}`,
        tunnelId: target,
        namedTunnel: name
      }
      if (!showQr) {
        state = runningState(session)
        return base
      }
      const qrResult = await mintConnectQr(session, target)
      if (qrResult.error) {
        return qrResult
      }
      return {
        ...base,
        ...qrResult
      }
    } catch {
      return { error: '无法确认本机 Orca 配对，请检查本机权限后重试。' }
    }
  }
  async function resetNamed(input) {
    let name
    try {
      name = validateTunnelName(typeof input === 'string' ? input : input?.name)
    } catch {
      return {
        error: '通道名称无效：仅支持 3-50 位小写字母、数字和连字符，且须以字母或数字开头和结尾。',
        transient: true
      }
    }
    const before = epoch
    await stopAndWait()
    if (epoch !== before || failure) {
      return { error: '已取消' }
    }
    const authError = await ensureCliSignedIn()
    if (authError) {
      return { error: authError }
    }
    if (epoch !== before || failure) {
      return { error: '已取消' }
    }
    state = '正在重置通道…'
    let alreadyAbsent = false
    try {
      await run(['delete', name, '--force'])
    } catch (error) {
      if (isTunnelNotFound(error)) {
        alreadyAbsent = true
      } else {
        return {
          error:
            diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
            '重置通道失败，原因未知，请检查 Dev Tunnels 版本与登录状态。'
        }
      }
    }
    state = '未开启'
    return { ok: true, tunnelName: name, alreadyAbsent }
  }
  async function devices() {
    try {
      const parsed = await orcaCli(['pair', 'devices', '--environment', 'local', '--json'])
      if (parsed?.ok === false || !Array.isArray(parsed?.result?.devices)) {
        return { error: '无法读取已配对设备列表，请稍后重试。' }
      }
      const list = parsed.result.devices
        .filter(
          (entry) =>
            entry &&
            typeof entry === 'object' &&
            typeof entry.deviceId === 'string' &&
            deviceIdPattern.test(entry.deviceId.trim()) &&
            !entry.deviceId.trim().startsWith('-')
        )
        .map((entry) => ({
          deviceId: entry.deviceId.trim(),
          name:
            typeof entry.name === 'string' && entry.name.trim()
              ? redactSensitive(entry.name.trim()).slice(0, 80)
              : '未命名设备',
          scope: entry.scope === 'mobile' || entry.scope === 'runtime' ? entry.scope : 'other',
          pairedAt: Number.isFinite(entry.pairedAt) ? entry.pairedAt : null,
          lastSeenAt: Number.isFinite(entry.lastSeenAt) ? entry.lastSeenAt : null
        }))
      return { devices: list }
    } catch {
      return { error: '无法读取已配对设备列表，请确认本机 Orca CLI 可用后重试。' }
    }
  }
  async function revokeDevice(input) {
    const rawId = typeof input === 'string' ? input : input?.deviceId
    const deviceId = typeof rawId === 'string' ? rawId.trim() : ''
    if (!deviceId || !deviceIdPattern.test(deviceId) || deviceId.startsWith('-')) {
      return { error: '设备 ID 无效，无法吊销。' }
    }
    try {
      const parsed = await orcaCli([
        'pair',
        'revoke',
        deviceId,
        '--environment',
        'local',
        '--json'
      ])
      if (parsed?.ok === false) {
        return { error: '吊销设备失败，请刷新设备列表后重试。' }
      }
      return { ok: true, deviceId }
    } catch {
      return { error: '吊销设备失败，请刷新设备列表后重试。' }
    }
  }
  async function login() {
    state = '正在等待微软登录…'
    try {
      await run(['user', 'login'])
      state = '登录已完成，正在继续开启连接…'
      return { signedIn: true }
    } catch (error) {
      return {
        error:
          diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
          '登录未完成。若组织策略限制，请联系管理员；否则请重试登录。'
      }
    }
  }
  function setPrimarySettings(input = {}) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      return { error: '设置参数格式无效。' }
    }
    let nextAutoStart = primarySettings.autoStart
    if ('autoStart' in input && input.autoStart !== undefined) {
      if (typeof input.autoStart !== 'boolean') {
        return { error: '自动开启选项必须为布尔值。' }
      }
      nextAutoStart = input.autoStart
    }
    let nextNamedTunnel = primarySettings.namedTunnel
    if ('namedTunnel' in input && input.namedTunnel !== undefined) {
      if (
        input.namedTunnel === null ||
        (typeof input.namedTunnel === 'string' && input.namedTunnel.trim() === '')
      ) {
        nextNamedTunnel = null
      } else if (typeof input.namedTunnel === 'string') {
        try {
          nextNamedTunnel = validateTunnelName(input.namedTunnel)
        } catch {
          return {
            error:
              '通道名称无效：仅支持 3-50 位小写字母、数字和连字符，且须以字母或数字开头和结尾。'
          }
        }
      } else {
        return {
          error:
            '通道名称无效：仅支持 3-50 位小写字母、数字和连字符，且须以字母或数字开头和结尾。'
        }
      }
    }
    const next = { autoStart: nextAutoStart, namedTunnel: nextNamedTunnel }
    if (settingsPath) {
      try {
        savePrimarySettings(settingsPath, next)
      } catch {
        return { error: '保存本地设置失败，请检查用户目录写入权限。' }
      }
    }
    primarySettings = next
    notify()
    return {
      ok: true,
      autoStart: next.autoStart,
      namedTunnel: next.namedTunnel,
      status: status()
    }
  }
  function parseNamedInput(input, defaultShowQr) {
    if (typeof input === 'string') {
      return { name: input, showQr: defaultShowQr, stopAndSwitch: false }
    }
    return {
      name: input?.name,
      showQr: input?.showQr === undefined ? defaultShowQr : !!input.showQr,
      stopAndSwitch: !!input?.stopAndSwitch
    }
  }
  return {
    start,
    stop: () => {
      const next = stopSession(true, true)
      notify()
      return next
    },
    status,
    setPrimarySettings,
    reloadPrimarySettings,
    code: (config) => exclusive(() => code(config)),
    connect: (input) => exclusive(() => connect(input), true, { cancelsReconnect: true }),
    startNamed: (input) =>
      exclusive(
        () => {
          const opts = parseNamedInput(input, false)
          return namedFlow(opts.name, { showQr: false, stopAndSwitch: opts.stopAndSwitch })
        },
        true,
        { cancelsReconnect: true }
      ),
    connectNamed: (input) =>
      exclusive(
        () => {
          const opts = parseNamedInput(input, true)
          return namedFlow(opts.name, { showQr: opts.showQr, stopAndSwitch: opts.stopAndSwitch })
        },
        true,
        { cancelsReconnect: true }
      ),
    resetNamed: (input) => exclusive(() => resetNamed(input), false, { cancelsReconnect: true }),
    devices,
    revokeDevice,
    login: () => exclusive(login)
  }
}

const customHelpers = {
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
}

export function statusBarSummary(primaryStatus, customSummary) {
  const pKind = primaryStatus?.statusKind ?? 'stopped'
  const primaryRunning = pKind === 'running' ? 1 : 0
  const customRunning = customSummary?.running ?? 0
  const totalRunning = primaryRunning + customRunning
  const hasError = pKind === 'error' || (customSummary?.error ?? 0) > 0
  const needsLogin = pKind === 'auth_required' || (customSummary?.loginRequired ?? 0) > 0
  const primaryReconnecting = pKind === 'reconnecting'
  const customReconnecting = (customSummary?.reconnecting ?? 0) > 0
  const reconnecting = primaryReconnecting || customReconnecting
  const starting = pKind === 'starting' || (customSummary?.starting ?? 0) > 0

  if (hasError) {
    return {
      id: 'tunnel',
      text: 'Dev Tunnel · 异常',
      tone: 'danger',
      tooltip: '有通道处于异常状态，点击打开侧栏查看详情'
    }
  }
  if (needsLogin) {
    return {
      id: 'tunnel',
      text: 'Dev Tunnel · 需登录',
      tone: 'warning',
      tooltip: '微软账号登录已过期，点击打开侧栏重新登录'
    }
  }
  if (reconnecting) {
    const tooltip =
      primaryReconnecting && customReconnecting
        ? '手机远程连接与附加通道正在自动重连，点击查看进度'
        : primaryReconnecting
          ? '手机远程连接正在自动重连，点击查看进度'
          : '附加通道正在自动重连，点击查看进度'
    return {
      id: 'tunnel',
      text: 'Dev Tunnel · 重连中',
      tone: 'warning',
      tooltip
    }
  }
  if (totalRunning > 0) {
    return {
      id: 'tunnel',
      text:
        primaryRunning === 1 && customRunning === 0
          ? 'Dev Tunnel · 已开启'
          : `Dev Tunnel · ${totalRunning} 运行中`,
      tone: 'success',
      tooltip:
        customRunning > 0
          ? `手机连接${primaryRunning ? '运行中' : '未开启'}，附加通道 ${customRunning} 个运行中`
          : '手机远程连接运行中，点击打开侧栏管理'
    }
  }
  if (starting) {
    return {
      id: 'tunnel',
      text: 'Dev Tunnel · 启动中…',
      tone: 'neutral',
      tooltip: '正在启动通道，点击打开侧栏查看进度'
    }
  }
  return {
    id: 'tunnel',
    text: 'Dev Tunnel',
    tone: 'neutral',
    tooltip: '打开「手机远程连接」侧栏管理连接与附加通道'
  }
}

export async function runAutoStart({
  primarySettings,
  tunnel: primaryTunnel,
  customTunnels: customManager,
  onUpdate = () => {},
  isCancelled = () => false
} = {}) {
  if (isCancelled()) {
    return { primary: 'cancelled', custom: { attempted: 0, started: 0, failed: 0 } }
  }

  const tasks = []
  let primaryResult = 'skipped'
  let customResult = { attempted: 0, started: 0, failed: 0 }

  if (primarySettings?.autoStart === true && primaryTunnel) {
    const st = primaryTunnel.status?.() ?? {}
    if (!st.active && !st.busy && st.statusKind !== 'reconnecting') {
      const targetName =
        primarySettings.namedTunnel ||
        st.savedNamedTunnel ||
        st.defaultTunnelName ||
        defaultTunnelName()
      const primaryTask = (async () => {
        if (isCancelled()) {
          primaryResult = 'cancelled'
          return
        }
        const promise = primaryTunnel.startNamed({ name: targetName, showQr: false })
        onUpdate()
        const res = await promise
        if (isCancelled()) {
          primaryTunnel.stop?.()
          primaryResult = 'cancelled'
          return
        }
        primaryResult = res?.error ? (res.login ? 'auth_required' : 'error') : 'started'
      })()
        .catch(() => {
          primaryResult = 'error'
        })
        .finally(() => {
          onUpdate()
        })
      tasks.push(primaryTask)
    }
  }

  if (customManager?.startAutoStart) {
    const customTask = (async () => {
      if (isCancelled()) {
        return
      }
      const promise = customManager.startAutoStart({ isCancelled })
      onUpdate()
      customResult = await promise
    })()
      .catch(() => {
        customResult = { attempted: 0, started: 0, failed: 1 }
      })
      .finally(() => {
        onUpdate()
      })
    tasks.push(customTask)
  }

  if (tasks.length > 0) {
    await Promise.allSettled(tasks)
  }
  return { primary: primaryResult, custom: customResult }
}

export function createPluginRuntime({
  tunnel: primaryTunnel,
  customTunnels: customManager,
  syncIntervalMs = 5000,
  onActivate = () => {}
}) {
  let activeOrca = null
  let lastStatusBarKey = ''
  let statusBarTimer = null
  let activationGen = 0

  function syncStatusBar() {
    if (!activeOrca?.host?.call) {
      return
    }
    const payload = statusBarSummary(primaryTunnel.status(), customManager.summary())
    const key = JSON.stringify(payload)
    if (key === lastStatusBarKey) {
      return
    }
    lastStatusBarKey = key
    void Promise.resolve(activeOrca.host.call('statusBar.update', payload)).catch(() => {
      // Ignore on hosts without statusBar.update support.
    })
  }

  function stopTimer() {
    clearInterval(statusBarTimer)
    statusBarTimer = null
  }

  function activate(orca) {
    activationGen++
    const myGen = activationGen
    activeOrca = orca
    lastStatusBarKey = ''
    onActivate()
    primaryTunnel.reloadPrimarySettings?.()
    for (const [name, handler] of Object.entries(primaryTunnel)) {
      if (name === 'reloadPrimarySettings') continue
      orca.panels.handle(name, async (input, ctx) => {
        try {
          return await handler(input, ctx)
        } finally {
          syncStatusBar()
        }
      })
    }
    const customHandlers = {
      customStatus: () => customManager.status(),
      customSave: (input) => customManager.save(input),
      customRemove: (input) => customManager.remove(input),
      customStart: (input) => customManager.start(input),
      customStop: (input) => customManager.stop(input),
      customRestart: (input) => customManager.restart(input),
      customProbeHealth: (input) => customManager.probeHealth(input)
    }
    for (const [name, handler] of Object.entries(customHandlers)) {
      orca.panels.handle(name, async (input, ctx) => {
        try {
          return await handler(input, ctx)
        } finally {
          syncStatusBar()
        }
      })
    }
    syncStatusBar()
    stopTimer()
    if (syncIntervalMs > 0) {
      statusBarTimer = setInterval(syncStatusBar, syncIntervalMs)
      statusBarTimer.unref?.()
    }

    const st = primaryTunnel.status()
    const primarySettings = {
      autoStart: st.autoStart === true,
      namedTunnel: st.savedNamedTunnel ?? null
    }
    const isCancelled = () => myGen !== activationGen || !activeOrca
    queueMicrotask(() => {
      if (isCancelled()) return
      void runAutoStart({
        primarySettings,
        tunnel: primaryTunnel,
        customTunnels: customManager,
        onUpdate: syncStatusBar,
        isCancelled
      }).finally(syncStatusBar)
    })
  }

  async function deactivate() {
    activationGen++
    stopTimer()
    activeOrca = null
    lastStatusBarKey = ''
    primaryTunnel.stop()
    await customManager.stopAll()
  }

  return { activate, deactivate, syncStatusBar, stopTimer }
}

export function createCustomManager(opts = {}) {
  return createCustomTunnelManager({
    run: cli,
    launch: (target) =>
      spawn(executable('devtunnel.exe'), ['host', target], {
        ...options,
        stdio: ['ignore', 'pipe', 'pipe']
      }),
    killPid: forceKillPid,
    helpers: customHelpers,
    ...opts
  })
}

let cachedOrcaPort = 6768
async function detectOrcaPorts() {
  const ports = new Set([6768, cachedOrcaPort])
  try {
    const offer = localOffer(await readLocal())
    const num = Number(offer.port)
    if (Number.isInteger(num) && num >= 1 && num <= 65535) {
      cachedOrcaPort = num
      ports.add(num)
    }
  } catch {
    // Best-effort probe; 6768 and cachedOrcaPort remain blocked.
  }
  return ports
}

let runtime = null
const syncStatusBar = () => runtime?.syncStatusBar()

const tunnel = controller(undefined, undefined, undefined, undefined, undefined, {
  settingsPath: defaultPrimarySettingsPath(),
  onChange: syncStatusBar
})

const customTunnels = createCustomManager({
  getOrcaPorts: detectOrcaPorts,
  getPrimaryTunnelNames: () => {
    const st = tunnel.status()
    const names = new Set([st.defaultTunnelName])
    if (st.namedTunnel) names.add(st.namedTunnel)
    if (st.savedNamedTunnel) names.add(st.savedNamedTunnel)
    if (st.tunnelId) names.add(st.tunnelId)
    return names
  },
  onChange: syncStatusBar
})

let processHooksRegistered = false
function registerProcessCleanup() {
  if (processHooksRegistered) {
    return
  }
  processHooksRegistered = true
  const cleanup = () => {
    runtime?.stopTimer()
    try {
      tunnel.stop()
    } catch {
      // Best-effort cleanup on worker teardown.
    }
    try {
      customTunnels.stopAllSync()
    } catch {
      // Best-effort cleanup on worker teardown.
    }
  }
  process.once('exit', cleanup)
  process.once('beforeExit', cleanup)
  for (const sig of ['SIGTERM', 'SIGINT']) {
    process.once(sig, () => {
      cleanup()
      // Defer termination to Orca's plugin host if it registered its own signal handler.
      if (process.listenerCount(sig) === 0) {
        process.exit(0)
      }
    })
  }
}

runtime = createPluginRuntime({
  tunnel,
  customTunnels,
  onActivate: registerProcessCleanup
})

export default function activate(orca) {
  return runtime.activate(orca)
}
export async function deactivate() {
  return runtime.deactivate()
}
