import { execFile, spawn } from 'node:child_process'
import { promisify, stripVTControlCharacters } from 'node:util'
import { existsSync } from 'node:fs'
import { isAbsolute, join, delimiter } from 'node:path'
import { hostname } from 'node:os'
import qr from './qr.mjs'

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

export function connectPayload(offer, host, token) {
  const [label, cluster] = host.split('.')
  const id = label.slice(0, -offer.port.length - 1)
  if (
    tunnelHost(`https://${host}`, offer.port) !== host ||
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
  const status = () => ({ state, host: running?.host ?? null, active: !!running, computer })
  function stop() {
    epoch++
    const session = running
    if (!session) {
      return status()
    }
    clearTimeout(session.timer)
    session.ready?.()
    session.host = null
    session.stopping = true
    if (session.child) {
      state = '正在停止'
      try {
        if (!session.child.kill()) {
          state = '停止失败，请检查任务管理器'
        }
      } catch {
        state = '停止失败，请检查任务管理器'
      }
    } else {
      running = undefined
      state = '已停止'
    }
    return status()
  }
  async function start() {
    if (running) {
      return status()
    }
    const session = {}
    session.started = new Promise((resolve) => {
      session.ready = resolve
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
      child.on('error', () => {
        if (running !== session) {
          return
        }
        session.ready()
        state = 'CLI 出错，请检查 PATH、登录和运行进程'
        if (!child.pid) {
          running = undefined
        }
      })
      child.once('close', () => {
        session.ready()
        clearTimeout(session.timer)
        if (running !== session) {
          return
        }
        running = undefined
        state = session.timeout
          ? '未检测到隧道地址，请检查 CLI 和登录'
          : session.stopping
            ? '已停止'
            : 'CLI 已退出，请检查登录及网络'
      })
      session.timer = setTimeout(() => {
        if (running === session && !session.host) {
          session.timeout = true
          stop()
        }
      }, 45000)
      for (const stream of [child.stdout, child.stderr]) {
        let tail = ''
        stream.on('data', (chunk) => {
          if (session.stopping || session.host || running !== session) {
            return
          }
          const lines = (tail + chunk.toString()).split(/[\r\n]/)
          tail = lines.pop().slice(-1024)
          for (const line of lines) {
            const host = tunnelHost(line, port)
            if (!host) {
              continue
            }
            clearTimeout(session.timer)
            session.host = host
            session.ready()
            state = 'CLI 运行中（未探测外网）'
            break
          }
        })
      }
    } catch {
      session.ready()
      if (running === session) {
        running = undefined
        state = '无法启动，请检查 Windows CLI、本机 Orca 和配对端口'
      }
    }
    return status()
  }
  async function code(config) {
    const session = running
    if (!session?.host) {
      return { error: '请先启动隧道' }
    }
    try {
      const offer = localOffer(await read())
      if (running !== session || !session.host || session.port !== offer.port) {
        return { error: '隧道或端口已变化，请重新启动' }
      }
      const { size, data } = qr.create(payload(offer, session.host, config), {
        errorCorrectionLevel: 'M'
      }).modules
      return { size, bits: data.join(''), host: session.host }
    } catch {
      return { error: '检查本机配对及两个 ID（均须为非零 GUID）' }
    }
  }
  let connecting = false
  async function connect() {
    if (connecting) {
      return { error: '正在准备连接' }
    }
    connecting = true
    const before = epoch
    let created = false
    let displayed = false
    let session
    try {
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
        if (!account || /not (?:logged|signed) in|please log in/i.test(account)) {
          throw new Error('Login required')
        }
      } catch {
        return {
          login: true,
          error: '无法确认登录。请登录微软 Dev Tunnels；若组织拒绝，请停止并联系管理员。'
        }
      }
      if (epoch !== before) {
        return { error: '已取消' }
      }
      created = !running
      if (created) {
        await start()
      }
      session = running
      if (!session || session.stopping) {
        return { error: '请检查本机 Orca 手机配对权限和端口。' }
      }
      await session.started
      if (!session.host || running !== session) {
        return { error: state }
      }
      const host = session.host
      const [label, cluster] = host.split('.')
      const id = label.slice(0, -session.port.length - 1)
      let token
      try {
        token = await run(['token', `${id}.${cluster}`, '--scopes', 'connect'])
      } catch {
        return { error: '未获准取得连接口令。请检查登录和组织授权，获准后重试。' }
      }
      const offer = localOffer(await read())
      if (running !== session || host !== session.host || session.port !== offer.port) {
        return { error: '本机端口或隧道已变化，请停止后重新连接。' }
      }
      let text
      try {
        text = connectPayload(offer, host, token)
      } catch {
        return { error: '无法核对口令的隧道、权限或有效期。请检查官方 CLI 版本和组织策略。' }
      }
      try {
        const { size, data } = qr.create(text, { errorCorrectionLevel: 'L' }).modules
        displayed = true
        return { size, bits: data.join(''), host }
      } catch {
        return { error: '连接信息过长，无法安全生成单码。' }
      }
    } catch {
      return { error: '无法确认本机 Orca 配对，请检查本机权限后重试。' }
    } finally {
      if (
        !displayed &&
        created &&
        running === session &&
        session &&
        !session.stopping &&
        epoch === before
      ) {
        stop()
      }
      connecting = false
    }
  }
  async function login() {
    try {
      await run(['user', 'login'])
      return { signedIn: true }
    } catch {
      return { error: '登录未完成。若组织拒绝，请联系管理员。' }
    }
  }
  return { start, stop, status, code, connect, login }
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
