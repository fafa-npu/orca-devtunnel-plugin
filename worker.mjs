import { execFile, spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { STATUS_CODES } from 'node:http'
import { StringDecoder } from 'node:string_decoder'
import { promisify, stripVTControlCharacters } from 'node:util'
import { existsSync } from 'node:fs'
import { isAbsolute, join, delimiter } from 'node:path'
import { constants, hostname } from 'node:os'
import qr from './qr.mjs'
import { boundedLine, diagnosticFields } from './host-output.mjs'

const guid =
  /^(?!00000000-0000-0000-0000-000000000000$)[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i
const options = { windowsHide: true, shell: false }
const computer = hostname()
  .replace(/[^a-zA-Z0-9._-]/g, '-')
  .slice(0, 63)

async function cli(args) {
  const { stdout } = await promisify(execFile)(executable('devtunnel.exe'), args, {
    ...options,
    timeout: args[1] === 'login' ? 90000 : 15000,
    maxBuffer: 65536
  })
  return stripVTControlCharacters(stdout).trim()
}

export function connectPayload(offer, host, token, expectedTunnel) {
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
  const ports = claims.tunnelPorts
  if (
    claims.tunnelId !== id ||
    claims.clusterId !== cluster ||
    claims.scp !== 'connect' ||
    !Number.isSafeInteger(claims.exp) ||
    claims.exp * 1000 <= Date.now() ||
    (claims.portNumber !== undefined && Number(claims.portNumber) !== +offer.port) ||
    (ports !== undefined &&
      ports !== +offer.port &&
      !(Array.isArray(ports) && ports.length === 1 && ports[0] === +offer.port))
  ) {
    throw new Error('Invalid tunnel scope')
  }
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
  const jsonStart = text.indexOf('{')
  const jsonEnd = text.lastIndexOf('}')
  if (jsonStart !== -1 && jsonEnd > jsonStart) {
    try {
      const parsed = JSON.parse(text.slice(jsonStart, jsonEnd + 1))
      if (
        typeof parsed?.token === 'string' &&
        /^[\w-]+\.[\w-]+\.[\w-]+$/.test(parsed.token.trim())
      ) {
        return parsed.token.trim()
      }
    } catch {
      // Fall back to text lines.
    }
  }
  for (const line of text.split(/\r?\n/)) {
    const match = /^\s*Token:\s*([\w-]+\.[\w-]+\.[\w-]+)\s*$/i.exec(line)
    if (match) {
      return match[1]
    }
  }
  throw new Error('Invalid tunnel token output')
}

function executable(name) {
  if (process.platform !== 'win32') {
    throw new Error('Windows only')
  }
  for (const dir of (process.env.PATH || '').split(delimiter)) {
    const file = join(dir.replace(/^"|"$/g, ''), name)
    if (isAbsolute(file) && existsSync(file)) {
      return file
    }
  }
  throw new Error('CLI unavailable')
}

async function readLocal() {
  const { stdout } = await promisify(execFile)(
    executable('orca.exe'),
    ['pair', '--mobile', '--address', '127.0.0.1', '--environment', 'local', '--json'],
    { ...options, timeout: 15000, maxBuffer: 512 * 1024 }
  )
  return JSON.parse(stdout).result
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

const signIn = 'CLI 明确提示未登录，请点「登录微软并继续」。'
function diagnostic(text) {
  const line = stripVTControlCharacters(text)
  if (/\b(?:access denied|forbidden|blocked by policy)\b/i.test(line)) {
    return '访问被拒绝，请停止并联系管理员。'
  }
  if (/\bnot (?:logged|signed) in\b|\bplease (?:log|sign) in\b/i.test(line)) {
    return signIn
  }
  if (/\b(?:unrecognized (?:command|option|argument)|unknown option)\b/i.test(line)) {
    return 'CLI 不识别参数，请核对官方 Dev Tunnels CLI 版本。'
  }
  if (/\b(?:address already in use|EADDRINUSE)\b/i.test(line)) {
    return '地址已被占用，请检查是否有重复的转发进程。'
  }
  if (/\b(?:rate limit exceeded|too many tunnels|tunnel limit)\b/i.test(line)) {
    return '账号隧道配额已满（Rate limit exceeded），请先运行 devtunnel list 并删除闲置隧道。'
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
    return `CLI 报告 HTTP ${code}。${known ?? '请向管理员反馈状态码。'}`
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
    return `CLI 报告系统错误码 ${Number(code)}。${advice}`
  }
  const hresult = /(?:^|\s)HRESULT(?:\s+|[:=]\s*)(0x[\da-f]{8})(?=\s|:\s|\.$|$)/i
    .exec(message)?.[1]
    .toLowerCase()
  if (hresults.has(hresult)) {
    return `CLI 报告 HRESULT ${hresult}。${advice}`
  }
  if (known) {
    return known
  }
  if (
    /\b(?:certificate (?:validation failed|has expired|verify failed|is invalid)|the remote certificate (?:was rejected|is invalid)|untrustedroot|cert_has_expired)\b|证书(?:验证失败|已过期|不受信任)/i.test(
      line
    )
  ) {
    return 'CLI 报告证书验证错误，请联系管理员。'
  }
  if (
    /\b(?:(?:request|connection|operation) (?:has )?timed out|TimeoutException|ETIMEDOUT|(?:request|connection) timeout (?:expired|exceeded))\b|(?:请求|连接|操作)超时/i.test(
      line
    )
  ) {
    return 'CLI 报告超时，原因未知。'
  }
  return null
}

function exitReason(code, signal) {
  if (Number.isInteger(code)) {
    return `退出码 ${code}`
  }
  return Object.hasOwn(constants.signals, signal) ? `信号 ${signal}` : '退出状态未知'
}

export function controller(
  read = readLocal,
  launch = (port) =>
    spawn(executable('devtunnel.exe'), ['host', '-p', port, '--protocol', 'http'], {
      ...options,
      stdio: ['ignore', 'pipe', 'pipe']
    }),
  run = cli
) {
  let state = '已停止'
  let running
  let epoch = 0
  let failure
  let busy = false
  const status = () => ({
    state: failure ?? state,
    login: failure?.includes(signIn) ?? false,
    busy: busy || !!running?.stopping || !!running?.exited,
    sessionId: running?.host ? running.id : null,
    active: !!running,
    computer
  })
  function fail(message) {
    failure ??= message
  }
  function stop(cancel = true) {
    if (cancel) {
      epoch++
    }
    const session = running
    if (!session || session.stopping || session.exited) {
      return status()
    }
    clearTimeout(session.timer)
    session.ready?.()
    session.readyTunnel?.()
    session.host = null
    session.tunnelId = null
    session.stopping = true
    if (session.child) {
      state = '正在停止'
      try {
        if (!session.child.kill() && running === session) {
          throw new Error('Stop failed')
        }
      } catch {
        session.stopping = false
        failure = `${failure ?? ''}停止失败，请检查任务管理器。`
      }
    } else {
      running = undefined
      state = '已停止'
    }
    return status()
  }
  async function startHost() {
    if (running) {
      return status()
    }
    const session = { id: randomUUID(), phase: '取得地址前' }
    session.started = new Promise((resolve) => {
      session.ready = resolve
    })
    session.tunnelReady = new Promise((resolve) => {
      session.readyTunnel = resolve
    })
    running = session
    state = '正在读取本机配对'
    try {
      const { port } = localOffer(await read())
      if (running !== session) {
        return status()
      }
      session.port = port
      state = '正在启动私有隧道'
      const child = (session.child = launch(port))
      child.on('error', (error) => {
        if (running !== session || session.stopping || session.exited) {
          return
        }
        clearTimeout(session.timer)
        session.host = null
        session.tunnelId = null
        session.ready()
        session.readyTunnel()
        fail(
          `devtunnel host ${session.phase}进程错误：${error.code === 'ENOENT' ? '找不到 CLI，请检查 PATH。' : '原因未知，请检查 CLI 是否可运行。'}`
        )
        if (!child.pid) {
          running = undefined
        } else {
          stop()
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
        if (!session.stopping && !failure) {
          state = `devtunnel host 在${session.phase}退出（${session.exited}），正在读取诊断。`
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
        session.ready()
        session.readyTunnel()
        session.finish?.()
        running = undefined
        if (session.stopping) {
          state = '已停止'
        } else {
          const fallback = session.hasOutput ? '有输出，但未识别错误类型' : '未收到有效输出'
          fail(
            `devtunnel host 在${session.phase}退出（${session.exited}）。${session.reason ?? `${fallback}，原因未知。`}`
          )
        }
      })
      const tails = []
      session.timer = setTimeout(() => {
        if (running === session && !session.host) {
          for (const reason of tails) {
            session.reason ??= reason()
          }
          fail(
            `devtunnel host 取得地址前超时（45 秒）。${session.reason ?? '未识别到匹配端口的地址，请核对 CLI 版本及转发端口。'}`
          )
          stop()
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
          }
          if (session.exited) {
            return
          }
          if (!session.tunnelId) {
            const target = tunnelTarget(line)
            if (target) {
              session.tunnelId = target
              session.readyTunnel()
            }
          }
          if (session.host) {
            return
          }
          const host = tunnelHost(line, port)
          if (host) {
            clearTimeout(session.timer)
            session.host = host
            session.phase = '取得地址后'
            session.ready()
            state = '私有隧道运行中（未探测外网）'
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
            ? '无法启动 devtunnel host，请检查官方 CLI 与 PATH。'
            : '无法读取本机手机配对，请检查 Orca 权限和端口。'
        )
      }
    }
    return status()
  }
  async function start() {
    if (busy || running) {
      return status()
    }
    failure = undefined
    return startHost()
  }
  async function code(config) {
    const session = running
    if (!session?.host) {
      return { error: '请先启动隧道' }
    }
    try {
      state = '正在生成配对码'
      const offer = localOffer(await read())
      if (running !== session || !session.host || session.port !== offer.port) {
        return { error: '隧道或端口已变化，请重新启动' }
      }
      const { size, data } = qr.create(payload(offer, session.host, config), {
        errorCorrectionLevel: 'M'
      }).modules
      session.phase = '出码后'
      state = '私有隧道运行中（未探测外网）'
      return { size, bits: data.join(''), sessionId: session.id }
    } catch {
      return { error: '检查本机配对及两个 ID（均须为非零 GUID）' }
    }
  }
  async function exclusive(action) {
    if (busy || running?.stopping || running?.exited) {
      return { error: '正在准备连接' }
    }
    busy = true
    failure = undefined
    const before = epoch
    const ownsNewHost = action === connect && !running
    try {
      const result = await action()
      if (running?.closed) {
        await running.closed
      }
      if (before !== epoch && !failure) {
        return { error: '已停止' }
      }
      if (failure || result.error) {
        fail(result.error)
        if (ownsNewHost && running && before === epoch) {
          stop(false)
        }
        return { error: failure, login: failure.includes(signIn) }
      }
      return result
    } finally {
      busy = false
    }
  }
  async function connect() {
    const before = epoch
    try {
      state = '正在检查 CLI 和登录状态'
      if (run === cli) {
        try {
          executable('devtunnel.exe')
        } catch {
          return { error: '请安装微软 Dev Tunnels CLI 并将 devtunnel.exe 加入 PATH，重启 Orca。' }
        }
        try {
          executable('orca.exe')
        } catch {
          return { error: '请将官方 orca.exe CLI 加入 PATH，重启 Orca。' }
        }
      }
      try {
        const account = await run(['user', 'show'])
        const reason = diagnostic(account)
        if (reason || !account.trim()) {
          return { error: reason ?? '登录状态为空，请核对 devtunnel user show。' }
        }
      } catch (error) {
        return {
          error:
            diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
            '无法确认登录状态，原因未知，请在本机核对 devtunnel user show。'
        }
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
      let token
      session.phase = '获取连接口令时'
      state = '正在获取连接口令'
      let raw
      try {
        raw = await run(['token', target, '--scopes', 'connect', '--json'])
      } catch (error) {
        return {
          error:
            diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
            '获取连接口令失败，原因未知，请核对 CLI 版本与授权。'
        }
      }
      if (running !== session || !session.host) {
        return { error: '隧道已停止' }
      }
      try {
        token = extractToken(raw)
      } catch {
        return { error: '无法解析连接口令输出，请核对官方 CLI 版本与授权。' }
      }
      session.phase = '复核端口时'
      state = '正在复核本机配对和端口'
      const offer = localOffer(await read())
      if (running !== session || host !== session.host || session.port !== offer.port) {
        return { error: '本机端口或隧道已变化，请停止后重新连接。' }
      }
      let text
      try {
        text = connectPayload(offer, host, token, target)
      } catch {
        return { error: '无法核对口令的隧道、权限或有效期。请检查官方 CLI 版本和组织策略。' }
      }
      try {
        const { size, data } = qr.create(text, { errorCorrectionLevel: 'L' }).modules
        session.phase = '出码后'
        state = '私有隧道运行中（未探测外网）'
        return { size, bits: data.join(''), sessionId: session.id }
      } catch {
        return { error: '连接信息过长，无法安全生成单码。' }
      }
    } catch {
      return { error: '无法确认本机 Orca 配对，请检查本机权限后重试。' }
    }
  }
  async function login() {
    state = '正在等待微软登录'
    try {
      await run(['user', 'login'])
      state = '登录命令已完成，请点「连接手机」重新出码。'
      return { signedIn: true }
    } catch (error) {
      return {
        error:
          diagnostic(`${error?.stderr ?? ''}\n${error?.stdout ?? ''}`) ??
          '登录未完成。若组织拒绝，请联系管理员；否则点「连接手机」重新检查。'
      }
    }
  }
  return {
    start,
    stop: () => stop(),
    status,
    code: (config) => exclusive(() => code(config)),
    connect: () => exclusive(connect),
    login: () => exclusive(login)
  }
}

const tunnel = controller()
export default function activate(orca) {
  for (const [name, handler] of Object.entries(tunnel)) {
    orca.panels.handle(name, handler)
  }
}
export function deactivate() {
  tunnel.stop()
}
