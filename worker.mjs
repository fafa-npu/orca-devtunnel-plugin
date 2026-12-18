import { execFile, spawn } from 'node:child_process'
import { promisify, stripVTControlCharacters } from 'node:util'
import { existsSync } from 'node:fs'
import { isAbsolute, join, delimiter } from 'node:path'
import qr from './qr.mjs'

const guid =
  /^(?!00000000-0000-0000-0000-000000000000$)[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i
const options = { windowsHide: true, shell: false }

function executable(name) {
  if (process.platform !== 'win32') throw Error('Windows only')
  for (const dir of (process.env.PATH || '').split(delimiter)) {
    const file = join(dir.replace(/^"|"$/g, ''), name)
    if (isAbsolute(file) && existsSync(file)) return file
  }
  throw Error('CLI unavailable')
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
  if (!port || +port > 65535 || !code || result.available !== true || result.scope !== 'mobile')
    throw Error('Invalid local pairing')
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
  )
    throw Error('Invalid mobile offer')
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
    if (match && match[2] === port) return match[1]
  }
  return null
}

export function payload(offer, host, config) {
  const { port, ...pair } = offer
  if (tunnelHost(`https://${host}`, port) !== host) throw Error('Wrong tunnel')
  const mobile = { v: 2, scope: 'mobile', endpoint: `wss://${host}`, ...pair }
  if (config === null)
    return `orca://pair?code=${Buffer.from(JSON.stringify(mobile)).toString('base64url')}`
  const { clientId, tenantId } = config
  if (![clientId, tenantId].every((id) => typeof id === 'string' && guid.test(id)))
    throw Error('Invalid Entra IDs')
  return 'orca-devtunnel:v1:' + JSON.stringify({ mobile, clientId, tenantId })
}

export function controller(
  read = readLocal,
  launch = (port) =>
    spawn(executable('devtunnel.exe'), ['host', '-p', port, '--protocol', 'http'], {
      ...options,
      stdio: ['ignore', 'pipe', 'pipe']
    })
) {
  let state = '已停止'
  let running
  const status = () => ({ state, host: running?.host ?? null, active: !!running })
  function stop() {
    const session = running
    if (!session) return status()
    clearTimeout(session.timer)
    session.host = null
    session.stopping = true
    if (session.child) {
      state = '正在停止'
      try {
        if (!session.child.kill()) state = '停止失败，请检查任务管理器'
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
    if (running) return status()
    const session = {}
    running = session
    state = '正在读取本机配对'
    try {
      const { port } = localOffer(await read())
      if (running !== session) return status()
      session.port = port
      state = '正在启动私有隧道'
      const child = (session.child = launch(port))
      child.on('error', () => {
        if (running !== session) return
        state = 'CLI 出错，请检查 PATH、登录和运行进程'
        if (!child.pid) running = undefined
      })
      child.once('close', () => {
        clearTimeout(session.timer)
        if (running !== session) return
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
          if (session.stopping || session.host || running !== session) return
          const lines = (tail + chunk.toString()).split(/[\r\n]/)
          tail = lines.pop().slice(-1024)
          for (const line of lines) {
            const host = tunnelHost(line, port)
            if (!host) continue
            clearTimeout(session.timer)
            session.host = host
            state = 'CLI 运行中（未探测外网）'
            break
          }
        })
      }
    } catch {
      if (running === session) {
        running = undefined
        state = '无法启动，请检查 Windows CLI、本机 Orca 和配对端口'
      }
    }
    return status()
  }
  async function code(config) {
    const session = running
    if (!session?.host) return { error: '请先启动隧道' }
    try {
      const offer = localOffer(await read())
      if (running !== session || !session.host || session.port !== offer.port)
        return { error: '隧道或端口已变化，请重新启动' }
      const { size, data } = qr.create(payload(offer, session.host, config), {
        errorCorrectionLevel: 'M'
      }).modules
      return { size, bits: data.join(''), host: session.host }
    } catch {
      return { error: '检查本机配对及两个 ID（均须为非零 GUID）' }
    }
  }
  return { start, stop, status, code }
}

const tunnel = controller()
export default function activate(orca) {
  for (const [name, handler] of Object.entries(tunnel)) orca.panels.handle(name, handler)
}
export function deactivate() {
  tunnel.stop()
}
