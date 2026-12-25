import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import {
  connectPayload,
  connectTokenClaims,
  controller,
  createCustomManager,
  createPluginRuntime,
  defaultPrimarySettingsPath,
  defaultTunnelName,
  executable,
  extractToken,
  loadPrimarySettings,
  localOffer,
  parseCliJson,
  parseSignedInAccount,
  payload,
  redactSensitive,
  runAutoStart,
  savePrimarySettings,
  statusBarSummary,
  tunnelHost,
  tunnelTarget,
  validateTunnelName,
  verifySinglePort,
  verifyStrictPortShow,
  verifyStrictPrivateAcl
} from './worker.mjs'
import {
  defaultStorePath,
  extractHostConnections,
  isHostTokenRefreshFailure,
  loadCustomTunnels,
  probeLocalHealth,
  saveCustomTunnels,
  validateCustomPort,
  validateCustomTunnelConfig,
  validateCustomTunnelId,
  validateLocalHealthUrl,
  verifyAnonymousModeAcl
} from './custom-tunnels.mjs'
import qr from './qr.mjs'

const privateShow = (tunnelId = 'sample.use', portNumber = 6768, extra = {}) =>
  JSON.stringify({
    tunnel: {
      tunnelId,
      ports: [{ portNumber, protocol: 'http' }],
      accessControl: [],
      ...extra
    }
  })

const privatePortShow = (tunnelId = 'sample.use', portNumber = 6768, extra = {}) =>
  JSON.stringify({
    port: {
      tunnelId,
      portNumber,
      protocol: 'http',
      accessControl: [],
      clientConnections: 0,
      ...extra
    }
  })

const host = 'sample-6768.use.devtunnels.ms'
const clientId = '00000000-0000-4000-8000-000000000001'
const tenantId = '00000000-0000-4000-8000-000000000002'
const endpoint = 'ws://127.0.0.1:6768'
const mobile = {
  v: 2,
  scope: 'mobile',
  endpoint,
  publicKeyB64: Buffer.alloc(32, 1).toString('base64'),
  deviceToken: 'ab'.repeat(24),
  pairedDeviceId: '00000000-0000-4000-8000-000000000003'
}
const result = (p = mobile) => ({
  available: true,
  scope: 'mobile',
  endpoint,
  pairingUrl: `orca://pair?code=${Buffer.from(JSON.stringify(p)).toString('base64url')}`
})

const token = (extra = {}) => {
  const body = { tunnelId: 'sample', clusterId: 'use', scp: 'connect', exp: 4102444800, ...extra }
  return `fake.${Buffer.from(JSON.stringify(body)).toString('base64url')}.${'a'.repeat(342)}`
}

test('one click only mints connect for the private process and refuses wider or stale credentials', async () => {
  const offer = localOffer(result())
  for (const extra of [
    { scp: 'connect manage' },
    { tunnelId: 'other' },
    { clusterId: undefined },
    { tunnelPorts: [6768, 7000] },
    { exp: 0 }
  ]) {
    assert.throws(() => connectPayload(offer, host, token(extra)))
  }
  let loggedIn = false
  let starts = 0
  let refused = false
  const tunnel = controller(
    async () => result(),
    () => {
      starts++
      const child = Object.assign(new EventEmitter(), {
        stdout: new EventEmitter(),
        stderr: new EventEmitter(),
        kill() {
          this.emit('close')
          return true
        }
      })
      queueMicrotask(() => {
        child.stdout.emit('data', `Hosting port 6768 at https://${host}/\r\n`)
        child.stdout.emit('data', 'Ready to accept connections for tunnel: sample.use\r\n')
      })
      return child
    },
    async (args) => {
      if (args[0] === 'user') {
        return loggedIn ? 'signed in' : 'not logged in'
      }
      if (args[0] === 'show') {
        assert.deepEqual(args, ['show', 'sample.use', '--json'])
        return privateShow('sample.use')
      }
      if (args[0] === 'port' && args[1] === 'show') {
        assert.deepEqual(args, ['port', 'show', 'sample.use', '-p', '6768', '--json'])
        return privatePortShow('sample.use')
      }
      assert.deepEqual(args, ['token', 'sample.use', '--scopes', 'connect', '--json'])
      if (refused) {
        throw new Error('private CLI output')
      }
      return JSON.stringify({ token: token() })
    }
  )
  assert.equal((await tunnel.connect()).login, true)
  assert.equal(starts, 0)
  loggedIn = true
  const expectedExpMs = 4102444800 * 1000
  assert.equal(connectTokenClaims(offer, host, token()).exp * 1000, expectedExpMs)
  for (let n = 0; n < 2; n++) {
    const code = await tunnel.connect()
    assert.equal(code.bits.length, code.size ** 2)
    assert.deepEqual(Object.keys(code).sort(), [
      'bits',
      'pairingCode',
      'sessionId',
      'size',
      'tokenExpiresAt'
    ])
    assert.ok(code.pairingCode.startsWith('orca-devtunnel:v2:'))
    assert.equal(code.tokenExpiresAt, expectedExpMs)
    assert.equal(tunnel.status().tokenExpiresAt, expectedExpMs)
  }
  assert.equal(starts, 1)
  tunnel.stop()
  refused = true
  const denied = await tunnel.connect()
  assert.ok(denied.error && !denied.error.includes('private CLI output'))
  assert.equal(tunnel.status().active, false)
})

test('both scan paths pin only the same port, key and device', () => {
  const offer = localOffer(result())
  const expected = { ...mobile, endpoint: `wss://${host}` }
  assert.deepEqual(
    JSON.parse(Buffer.from(payload(offer, host, null).split('=')[1], 'base64url')),
    expected
  )
  const text = payload(offer, host, { clientId, tenantId })
  assert.ok(text.startsWith('orca-devtunnel:v1:'))
  assert.deepEqual(JSON.parse(text.slice('orca-devtunnel:v1:'.length)), {
    mobile: expected,
    clientId,
    tenantId
  })
  for (const p of [{ relay: {} }, { scope: 'runtime' }, { endpoint: 'ws://example.org:6768' }]) {
    assert.throws(() => localOffer(result({ ...mobile, ...p })))
  }
  for (const invalid of [
    'common',
    '',
    `${clientId}/authorize`,
    '00000000-0000-0000-0000-000000000000'
  ]) {
    assert.throws(() => payload(offer, host, { clientId, tenantId: invalid }))
  }
  for (const suffix of ['.example', '@example', '/secret', '?x', '#x', ':80']) {
    assert.equal(tunnelHost(`https://${host}${suffix}`, '6768'), null)
  }
  assert.equal(tunnelHost(`https://${host}`, '6769'), null)
})

test('start is exclusive, handles split CLI output, returns an offline matrix and stops only its own process', async () => {
  const child = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    kill() {
      this.emit('close')
      return true
    }
  })
  let starts = 0
  const tunnel = controller(
    async () => result(),
    (port) => {
      assert.equal(port, '6768')
      starts++
      return child
    }
  )
  await Promise.all([tunnel.start(), tunnel.start()])
  assert.equal(starts, 1)
  child.stdout.emit('data', 'Connect via browser: https://sample-')
  child.stdout.emit('data', '6768.use.devtunnels.ms, https://invalid.example\r\n')
  assert.ok(tunnel.status().sessionId)
  for (const config of [null, { clientId, tenantId }]) {
    const { bits, size } = await tunnel.code(config)
    assert.ok(size > 21)
    assert.equal(bits.length, size * size)
    assert.match(bits, /^[01]+$/)
  }
  assert.equal(tunnel.stop().active, false)
  assert.ok((await tunnel.code(null)).error)
})

function simulated(
  run = async ([command, sub, target]) =>
    command === 'user'
      ? 'signed in'
      : command === 'show'
        ? privateShow(sub)
        : command === 'port' && sub === 'show'
          ? privatePortShow(target)
          : token()
) {
  const child = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    kill() {
      this.emit('close', null, 'SIGTERM')
      return true
    }
  })
  const tunnel = controller(
    async () => result(),
    () => child,
    run
  )
  return { child, tunnel }
}

test('close before address keeps the first safe diagnostic, including a split final line', async () => {
  const { child, tunnel } = simulated()
  await tunnel.start()
  child.stderr.emit('data', `private@example.invalid ${token()} not log`)
  child.stderr.emit('data', `ged in https://${host} ${mobile.deviceToken}`)
  child.emit('close', 0)
  const status = tunnel.status()
  assert.match(status.state, /建立连接时.*退出码 0.*登录微软账号/)
  assert.equal(status.login, true)
  assert.equal(status.statusKind, 'auth_required')
  assert.doesNotMatch(JSON.stringify(status), /example\.invalid|fake\.|devtunnels\.ms|abababab/)
  const stopped = tunnel.stop()
  assert.equal(stopped.statusKind, 'stopped')
  assert.equal(stopped.state, '未开启')
  assert.equal(stopped.login, false)
})

test('host exit beats a late token error and does not restart on duplicate requests', async () => {
  const pending = Promise.withResolvers()
  const requested = Promise.withResolvers()
  const { child, tunnel } = simulated(async ([command, sub, target]) => {
    if (command === 'user') {
      return 'signed in'
    }
    if (command === 'show') {
      return privateShow(sub)
    }
    if (command === 'port' && sub === 'show') {
      return privatePortShow(target)
    }
    requested.resolve()
    return pending.promise
  })
  await tunnel.start()
  child.stdout.emit('data', `https://${host}\nReady to accept connections for tunnel: sample.use\n`)
  child.stdout.emit('end')
  const first = tunnel.connect()
  await requested.promise
  assert.ok((await tunnel.connect()).error)
  child.emit('exit', null, 'SIGTERM')
  pending.reject(new Error('sensitive'))
  await new Promise((resolve) => setImmediate(resolve))
  child.stderr.emit('data', 'Access denied\nnot logged in')
  child.emit('close', null, 'SIGTERM')
  const { error } = await first
  assert.match(error, /获取连接口令时.*SIGTERM.*访问被拒绝/)
  assert.equal(tunnel.status().state, error)
  assert.equal(tunnel.status().login, false)
  assert.equal(tunnel.status().active, false)
})

test('after QR creation a clean unexpected exit invalidates the session without guessing login', async () => {
  const { child, tunnel } = simulated()
  await tunnel.start()
  child.stdout.emit('data', `https://${host}\nReady to accept connections for tunnel: sample.use\n`)
  const code = await tunnel.connect()
  assert.equal(code.sessionId, tunnel.status().sessionId)
  assert.ok(code.bits)
  child.stderr.emit('data', `private ${host}`)
  child.emit('close', 0)
  assert.match(tunnel.status().state, /生成配对码后.*退出码 0.*原因未知/)
  assert.equal(tunnel.status().sessionId, null)
  assert.equal(tunnel.status().login, false)
})

test('timeout and explicit stop are not unexpected exits', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const { tunnel } = simulated()
  await tunnel.start()
  t.mock.timers.tick(45000)
  assert.match(tunnel.status().state, /超时/)
  assert.equal(tunnel.status().active, false)
  assert.equal(tunnel.status().statusKind, 'error')
  await tunnel.start()
  tunnel.stop()
  assert.equal(tunnel.status().state, '未开启')
  assert.equal(tunnel.status().statusKind, 'stopped')
})

test('an unknown user lookup failure does not invite login or disclose CLI text', async () => {
  const { tunnel } = simulated(async () => {
    throw Object.assign(new Error('private'), { stderr: `private ${host}` })
  })
  const response = await tunnel.connect()
  assert.equal(response.login, false)
  assert.match(response.error, /原因未知/)
  assert.doesNotMatch(response.error, /private|devtunnels\.ms/)
  assert.equal(tunnel.status().active, false)
})

test('a late invalid offer cannot mask a host exit during port verification', async () => {
  const { child } = simulated()
  let reads = 0
  const tunnel = controller(
    async () => {
      if (++reads === 1) {
        return result()
      }
      child.emit('close', 23)
      return { available: false }
    },
    () => child,
    async ([command, sub, target]) =>
      command === 'user'
        ? 'signed in'
        : command === 'show'
          ? privateShow(sub)
          : command === 'port' && sub === 'show'
            ? privatePortShow(target)
            : token()
  )
  await tunnel.start()
  child.stdout.emit('data', `https://${host}\nReady to accept connections for tunnel: sample.use\n`)
  const { error } = await tunnel.connect()
  assert.match(error, /核对本机端口时.*退出码 23/)
  assert.equal(tunnel.status().state, error)
})

test('host exit distinguishes empty streams from opaque output without exposing numeric lookalikes', async () => {
  for (const text of [
    '',
    '\r\n \t\x1b[32m\x1b[0m',
    '\u0000\u200b',
    ' '.repeat(1100),
    Buffer.from([0xff])
  ]) {
    const { child, tunnel } = simulated()
    await tunnel.start()
    child.stdout.emit('data', text)
    child.emit('close', 1)
    assert.match(tunnel.status().state, /建立连接时.*退出码 1.*未收到有效输出.*原因未知/)
  }
  const { child, tunnel } = simulated()
  await tunnel.start()
  const secret = [
    `https://${host}:403/${mobile.deviceToken}`,
    `C:\\private\\HTTP 401\\${token()}`,
    'HTTP 407@example.invalid',
    'HTTP 500.123.45.67',
    'HTTP 401:8443',
    'http:403',
    'HTTP 599',
    'HTTP status code: 403-secret',
    'port 10061, account 404, code 503',
    'Win32 error 100610',
    'Socket error 10061/private',
    'System error 6768',
    'HRESULT: 0x80070005deadbeef',
    'HRESULT: 0x12345678'
  ].join('\n')
  child.stderr.emit('data', secret)
  child.emit('close', 1)
  assert.equal(
    tunnel.status().state,
    '远程连接在建立连接时中断（退出码 1）。有输出，但未识别错误类型，原因未知。'
  )
  assert.equal(tunnel.status().login, false)
})

test('connect drains a split final HTTP failure after exit and ignores stale child callbacks', async () => {
  const { child } = simulated()
  const next = simulated().child
  const children = [child, next]
  const tunnel = controller(
    async () => result(),
    () => {
      const current = children.shift()
      if (current === child) {
        queueMicrotask(() => {
          child.stdout.emit('data', `opaque ${token()}\n`)
          child.stderr.emit('data', 'HTTP/1.1 4')
          child.emit('exit', 1)
          child.stderr.emit('data', `29 Too Many Requests ${mobile.deviceToken}`)
          child.stderr.emit('end')
          child.stdout.emit('data', 'not logged in\n')
          child.emit('close', 1)
        })
      } else {
        queueMicrotask(() =>
          next.stdout.emit(
            'data',
            `https://${host}/\nReady to accept connections for tunnel: sample.use\n`
          )
        )
      }
      return current
    },
    async ([command, sub, target]) =>
      command === 'user'
        ? 'signed in'
        : command === 'show'
          ? privateShow(sub)
          : command === 'port' && sub === 'show'
            ? privatePortShow(target)
            : token()
  )
  const first = await tunnel.connect()
  assert.equal(
    first.error,
    '远程连接在建立连接时中断（退出码 1）。服务返回 HTTP 429。请向管理员反馈此状态码。'
  )
  assert.equal(first.login, false)
  const code = await tunnel.connect()
  assert.ok(code.bits)
  const current = tunnel.status()
  child.stdout.emit('data', 'HTTP 503\n')
  child.stdout.emit('end')
  child.emit('error', new Error('stale'))
  assert.deepEqual(tunnel.status(), current)
  tunnel.stop()
})

test('only explicit host error contexts produce codes or fixed failure categories', async () => {
  for (const [line, expected] of [
    ['Response status code does not indicate success: 403 (Forbidden).', /HTTP 403.*访问被拒绝/],
    ['System.Net.Sockets.SocketException (10061): private', /系统错误码 10061/],
    ['Win32 error: 5: Access denied', /系统错误码 5.*访问被拒绝/],
    ['HRESULT: 0x80072EE7', /HRESULT 0x80072ee7/],
    ['The remote certificate is invalid', /证书验证失败/],
    ['The request timed out', /连接请求超时/],
    ['连接超时', /连接请求超时/]
  ]) {
    const { child, tunnel } = simulated()
    await tunnel.start()
    for (const byte of Buffer.from(`${line} private@example.invalid`)) {
      child.stdout.emit('data', Buffer.from([byte]))
    }
    child.stdout.emit('end')
    child.emit('exit', 1)
    child.emit('close', 1)
    assert.match(tunnel.status().state, expected)
    assert.doesNotMatch(tunnel.status().state, /private|example/)
  }
})

test('host ignores timing and path fields without dropping independent evidence on the same line', async () => {
  for (const [line, expected] of [
    ['HTTP 500 ms', /未识别错误类型/],
    ['HTTP/2 408 milliseconds', /未识别错误类型/],
    ['HTTP 504 秒', /未识别错误类型/],
    [String.raw`C:\reports\ETIMEDOUT\data.txt`, /未识别错误类型/],
    ['https://example.invalid/logs/UntrustedRoot/2025', /未识别错误类型/],
    ['https://example.invalid/forbidden/ETIMEDOUT HTTP 503', /HTTP 503/],
    [String.raw`C:\reports\ETIMEDOUT\data.txt certificate validation failed`, /证书验证失败/],
    ['HTTP 500 ms; HTTP 429', /HTTP 429/],
    ['HTTP 500 ms; request timed out', /连接请求超时/]
  ]) {
    const { child, tunnel } = simulated()
    await tunnel.start()
    child.stderr.emit('data', `${line}\n`)
    child.emit('close', 1)
    assert.match(tunnel.status().state, expected)
    assert.doesNotMatch(tunnel.status().state, /example|reports|HTTP 500/)
  }
})

test('a long diagnostic preserves its first status regardless of chunk and line endings', async () => {
  const line = `HTTP 502 ${'x'.repeat(1024)}`
  for (const chunks of [[`${line}\n`], [line, '\n'], [line], [...line, '\r', '\n']]) {
    const { child, tunnel } = simulated()
    await tunnel.start()
    for (const chunk of chunks) {
      child.stdout.emit('data', chunk)
    }
    child.emit('exit', 1)
    child.stdout.emit('end')
    child.emit('close', 1)
    assert.equal(
      tunnel.status().state,
      '远程连接在建立连接时中断（退出码 1）。服务返回 HTTP 502。请向管理员反馈此状态码。'
    )
  }
})

test('quoted paths and rates are opaque, but separate errors remain visible on either stream', async () => {
  const path = String.raw`"C:\reports\daily HTTP 503 report.txt"`
  for (const [line, expected] of [
    [path, /未识别错误类型/],
    [String.raw`'C:\Program Files\logs\certificate validation failed.txt'`, /未识别错误类型/],
    ['HTTP 500 ms/request', /未识别错误类型/],
    ['HTTP 504 seconds/operation', /未识别错误类型/],
    [`${path} HTTP 502 Bad Gateway`, /HTTP 502/],
    [`HTTP 500 ms/request; ${path} request timed out`, /连接请求超时/],
    [`HTTP 429 Too Many Requests ${path}`, /HTTP 429/]
  ]) {
    for (const stream of ['stdout', 'stderr']) {
      const { child, tunnel } = simulated()
      await tunnel.start()
      for (const chunk of stream === 'stdout' ? [line, '\n'] : [...line]) {
        child[stream].emit('data', chunk)
      }
      child.emit('close', 1)
      assert.match(tunnel.status().state, expected)
      assert.doesNotMatch(tunnel.status().state, /reports|HTTP 50[034]/)
    }
  }
})

test('a cut is neither a status terminator nor the start of a fresh diagnostic', async () => {
  for (let padding = 487; padding <= 515; padding++) {
    const line = `${'x'.repeat(padding)} HTTP 500 ms ${'x'.repeat(600)}`
    for (const stream of ['stdout', 'stderr']) {
      const { child, tunnel } = simulated()
      await tunnel.start()
      const chunks = stream === 'stdout' ? [`${line}\n`] : [line.slice(0, 510), line.slice(510)]
      for (const chunk of chunks) {
        child[stream].emit('data', chunk)
      }
      child.emit('exit', 1)
      child[stream].emit('end')
      child.emit('close', 1)
      assert.match(tunnel.status().state, /未识别错误类型/)
    }
  }
  const { child, tunnel } = simulated()
  await tunnel.start()
  child.stderr.emit('data', `"C:\\reports\\${'x'.repeat(1100)} HTTP 503 report.txt"`)
  child.emit('close', 1)
  assert.match(tunnel.status().state, /未识别错误类型/)
})

test('uses real tunnel ID from Ready line and parses JSON or multiline token output', async () => {
  const realHost = 'xrsx2xnw-6768.asse.devtunnels.ms'
  const realTarget = 'spiffy-fog-crkqn6c.asse'
  const realJwt = token({ tunnelId: 'spiffy-fog-crkqn6c', clusterId: 'asse' })
  assert.equal(tunnelTarget(`Ready to accept connections for tunnel: ${realTarget}`), realTarget)
  assert.equal(extractToken(realJwt), realJwt)
  assert.equal(
    extractToken(JSON.stringify({ tunneldId: realTarget, scope: 'connect', token: realJwt })),
    realJwt
  )
  assert.equal(
    extractToken(
      `Welcome to dev tunnels!\r\nYou are using an older version...\r\n${JSON.stringify({
        tunneldId: realTarget,
        scope: 'connect',
        token: realJwt
      })}`
    ),
    realJwt
  )
  assert.equal(
    extractToken(
      `Token tunnel ID: ${realTarget}\r\nToken scope: connect\r\nToken: ${realJwt}\r\n`
    ),
    realJwt
  )
  const offer = localOffer(result())
  const encoded = connectPayload(offer, realHost, realJwt, realTarget)
  assert.ok(encoded.startsWith('orca-devtunnel:v2:'))
  assert.throws(() => connectPayload(offer, realHost, realJwt, 'wrong-id.asse'))

  let seenArgs = null
  const child = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    kill() {
      this.emit('close')
      return true
    }
  })
  const tunnel = controller(
    async () => result(),
    () => {
      queueMicrotask(() => {
        child.stdout.emit('data', `Connect via browser: https://${realHost}\r\n`)
        setTimeout(() => {
          child.stdout.emit('data', `Ready to accept connections for tunnel: ${realTarget}\r\n`)
        }, 20)
      })
      return child
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') return privateShow(realTarget)
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow(realTarget)
      seenArgs = args
      return JSON.stringify({ tunneldId: realTarget, scope: 'connect', token: realJwt })
    }
  )
  const code = await tunnel.connect()
  assert.deepEqual(seenArgs, ['token', realTarget, '--scopes', 'connect', '--json'])
  assert.ok(code.bits && code.size > 21)
  tunnel.stop()
})

test('recognizes tunnel quota rate limit exceeded error', async () => {
  const { child, tunnel } = simulated()
  await tunnel.start()
  child.stderr.emit('data', 'Error: Rate limit exceeded for tunnel creation.\n')
  child.emit('close', 1)
  assert.match(tunnel.status().state, /配额已满/)
})

test('named tunnel creates private tunnel when show returns not found, adds port, hosts name, and mints 24h connect token QR', async () => {
  const name = 'orca-my-desktop'
  const namedHost = 'abc12345-6768.asse.devtunnels.ms'
  const fullId = `${name}.asse`
  const expSec = 4102444800
  const namedJwt = token({ tunnelId: name, clusterId: 'asse', exp: expSec })
  const cliCalls = []
  let launchArgs = null
  let kills = 0
  let createdOnServer = false
  let portAddedOnServer = false
  const child = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    kill() {
      kills++
      this.emit('close', 0)
      return true
    }
  })
  const tunnel = controller(
    async () => result(),
    (port, tunnelName) => {
      launchArgs = [port, tunnelName]
      queueMicrotask(() => {
        child.stdout.emit('data', `Connect via browser: https://${namedHost}\r\n`)
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${fullId}\r\n`)
      })
      return child
    },
    async (args) => {
      cliCalls.push(args)
      assert.ok(!args.includes('--allow-anonymous'), 'must never pass --allow-anonymous')
      assert.ok(!args.includes('-a'), 'must never pass -a')
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') {
        if (!createdOnServer) {
          throw Object.assign(new Error('Command failed'), {
            stderr: `Tunnel not found: ${name}\r\n`
          })
        }
        return JSON.stringify({
          tunnel: {
            tunnelId: fullId,
            ports: portAddedOnServer ? [{ portNumber: 6768, protocol: 'http' }] : [],
            accessControl: []
          }
        })
      }
      if (args[0] === 'create') {
        createdOnServer = true
        return JSON.stringify({ tunnel: { tunnelId: fullId, ports: [], accessControl: [] } })
      }
      if (args[0] === 'port' && args[1] === 'create') {
        portAddedOnServer = true
        return JSON.stringify({ portNumber: 6768, protocol: 'http' })
      }
      if (args[0] === 'port' && args[1] === 'show') {
        return privatePortShow(fullId)
      }
      if (args[0] === 'token') {
        return JSON.stringify({ tunneldId: fullId, scope: 'connect', token: namedJwt })
      }
      throw new Error(`Unexpected CLI args: ${args.join(' ')}`)
    }
  )
  const code = await tunnel.connectNamed({ name })
  assert.deepEqual(cliCalls, [
    ['user', 'show'],
    ['show', name, '--json'],
    ['create', name, '--expiration', '30d', '--json'],
    ['port', 'create', name, '-p', '6768', '--protocol', 'http', '--json'],
    ['show', name, '--json'],
    ['port', 'show', name, '-p', '6768', '--json'],
    ['token', fullId, '--scopes', 'connect', '--json']
  ])
  assert.deepEqual(launchArgs, ['6768', name])
  assert.equal(code.tunnelUrl, `https://${namedHost}`)
  assert.equal(code.tunnelId, fullId)
  assert.equal(code.namedTunnel, name)
  assert.equal(code.tokenExpiresAt, expSec * 1000)

  const expectedPayload = connectPayload(localOffer(result()), namedHost, namedJwt, fullId)
  assert.equal(code.pairingCode, expectedPayload)
  assert.ok(code.pairingCode.startsWith('orca-devtunnel:v2:'))
  const expectedQr = qr.create(expectedPayload, {
    errorCorrectionLevel: 'L'
  }).modules
  assert.equal(code.size, expectedQr.size)
  assert.equal(code.bits, expectedQr.data.join(''))

  const st = tunnel.status()
  assert.equal(st.active, true)
  assert.equal(st.namedTunnel, name)
  assert.equal(st.tunnelUrl, `https://${namedHost}`)
  assert.equal(st.tunnelId, fullId)
  assert.equal(st.tokenExpiresAt, expSec * 1000)

  // stop() only kills devtunnel host, never deletes the named tunnel
  tunnel.stop()
  assert.equal(kills, 1)
  assert.equal(
    cliCalls.some((args) => args[0] === 'delete'),
    false
  )
  assert.equal(tunnel.status().active, false)
  assert.equal(tunnel.status().tunnelUrl, null)
  assert.equal(tunnel.status().tunnelId, null)
  assert.equal(tunnel.status().tokenExpiresAt, null)
})

test('named tunnel reuses running host without respawning and refreshes 24h tokenExpiresAt', async () => {
  const name = 'orca-stable-box'
  const namedHost = 'fixed999-6768.use.devtunnels.ms'
  const fullId = `${name}.use`
  const cliCalls = []
  let starts = 0
  let tokenCount = 0
  const exp1 = 4102444800
  const exp2 = 4102531200
  const jwt1 = token({ tunnelId: name, clusterId: 'use', exp: exp1 })
  const jwt2 = token({ tunnelId: name, clusterId: 'use', exp: exp2 })
  const child = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    kill() {
      this.emit('close', 0)
      return true
    }
  })
  const tunnel = controller(
    async () => result(),
    (port, tunnelName) => {
      starts++
      assert.equal(port, '6768')
      assert.equal(tunnelName, name)
      queueMicrotask(() => {
        child.stdout.emit('data', `Hosting port 6768 at https://${namedHost}/\r\n`)
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${fullId}\r\n`)
      })
      return child
    },
    async (args) => {
      cliCalls.push(args)
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') {
        return JSON.stringify({
          tunnel: {
            tunnelId: fullId,
            ports: [{ portNumber: 6768, protocol: 'http' }],
            accessControl: []
          }
        })
      }
      if (args[0] === 'port' && args[1] === 'show') {
        return privatePortShow(fullId)
      }
      if (args[0] === 'token') {
        tokenCount++
        return JSON.stringify({ token: tokenCount === 1 ? jwt1 : jwt2 })
      }
      throw new Error(`Unexpected CLI call: ${args.join(' ')}`)
    }
  )
  const first = await tunnel.connectNamed(name)
  assert.ok(first.bits)
  assert.equal(first.tunnelUrl, `https://${namedHost}`)
  assert.equal(first.tunnelId, fullId)
  assert.equal(first.tokenExpiresAt, exp1 * 1000)
  assert.equal(first.pairingCode, connectPayload(localOffer(result()), namedHost, jwt1, fullId))
  assert.equal(tunnel.status().tokenExpiresAt, exp1 * 1000)
  assert.equal(starts, 1)
  assert.deepEqual(cliCalls, [
    ['user', 'show'],
    ['show', name, '--json'],
    ['port', 'show', name, '-p', '6768', '--json'],
    ['token', fullId, '--scopes', 'connect', '--json']
  ])

  // Calling connectNamed again reuses the running host process and mints a refreshed token
  const second = await tunnel.connectNamed({ name, showQr: true })
  assert.ok(second.bits)
  assert.equal(second.sessionId, first.sessionId)
  assert.equal(second.tokenExpiresAt, exp2 * 1000)
  assert.equal(second.pairingCode, connectPayload(localOffer(result()), namedHost, jwt2, fullId))
  assert.equal(tunnel.status().tokenExpiresAt, exp2 * 1000)
  assert.equal(starts, 1)
  assert.deepEqual(cliCalls, [
    ['user', 'show'],
    ['show', name, '--json'],
    ['port', 'show', name, '-p', '6768', '--json'],
    ['token', fullId, '--scopes', 'connect', '--json'],
    ['show', name, '--json'],
    ['port', 'show', name, '-p', '6768', '--json'],
    ['token', fullId, '--scopes', 'connect', '--json']
  ])
  tunnel.stop()
})

test('named tunnel handles CLI welcome/upgrade banner before JSON in show, create, and token', async () => {
  const banner = 'Welcome to dev tunnels!\r\nYou are using an older version of devtunnel.\r\n'
  assert.deepEqual(parseCliJson(`${banner}{"ok":true}`), { ok: true })
  assert.throws(() => parseCliJson('no json here'))

  const name = 'orca-banner-test'
  const namedHost = 'bann1234-6768.asse.devtunnels.ms'
  const fullId = `${name}.asse`
  const bannerJwt = token({ tunnelId: name, clusterId: 'asse', exp: 4102444800 })
  const cliCalls = []
  let showReturnsFound = false
  const makeChild = () =>
    Object.assign(new EventEmitter(), {
      stdout: new EventEmitter(),
      stderr: new EventEmitter(),
      kill() {
        this.emit('close', 0)
        return true
      }
    })

  const tunnel = controller(
    async () => result(),
    () => {
      const child = makeChild()
      queueMicrotask(() => {
        child.stdout.emit('data', `Connect via browser: https://${namedHost}\r\n`)
      })
      return child
    },
    async (args) => {
      cliCalls.push(args)
      if (args[0] === 'user') return 'signed in'
      if (args[0] === 'show') {
        if (!showReturnsFound) {
          throw Object.assign(new Error('not found'), { stdout: `Tunnel not found: ${name}` })
        }
        return `${banner}${JSON.stringify({
          tunnel: {
            tunnelId: fullId,
            ports: [{ portNumber: 6768, protocol: 'http' }],
            accessControl: []
          }
        })}`
      }
      if (args[0] === 'create') {
        showReturnsFound = true
        return `${banner}${JSON.stringify({
          tunnel: { tunnelId: fullId, ports: [], accessControl: [] }
        })}`
      }
      if (args[0] === 'port' && args[1] === 'create') {
        return `${banner}${JSON.stringify({ portNumber: 6768, protocol: 'http' })}`
      }
      if (args[0] === 'port' && args[1] === 'show') {
        return `${banner}${privatePortShow(fullId)}`
      }
      if (args[0] === 'token') {
        return `${banner}${JSON.stringify({ tunneldId: fullId, scope: 'connect', token: bannerJwt })}`
      }
      throw new Error(`Unexpected: ${args.join(' ')}`)
    }
  )

  // Path 1: banner before create + port + token JSON
  const created = await tunnel.connectNamed(name)
  assert.ok(created.bits)
  assert.equal(created.tunnelId, fullId)
  assert.ok(created.pairingCode.startsWith('orca-devtunnel:v2:'))
  assert.equal(created.tokenExpiresAt, 4102444800 * 1000)
  tunnel.stop()

  // Path 2: banner before show + port show + token JSON (reuses existing tunnel without create/port create)
  showReturnsFound = true
  cliCalls.length = 0
  const reused = await tunnel.connectNamed(name)
  assert.ok(reused.bits)
  assert.equal(reused.tunnelId, fullId)
  assert.equal(reused.tokenExpiresAt, 4102444800 * 1000)
  assert.deepEqual(cliCalls, [
    ['user', 'show'],
    ['show', name, '--json'],
    ['port', 'show', name, '-p', '6768', '--json'],
    ['token', fullId, '--scopes', 'connect', '--json']
  ])
  tunnel.stop()
})

test('named tunnel rejects invalid tunnel names, anonymous tunnels, and non-404 show errors', async () => {
  for (const bad of [
    '',
    'ab',
    'a'.repeat(51),
    'Orca-Dev',
    '-orca-dev',
    'orca-dev-',
    'orca_dev',
    'orca dev',
    'orca;whoami',
    null,
    undefined
  ]) {
    assert.throws(() => validateTunnelName(bad))
  }
  assert.equal(validateTunnelName('  orca-dev-1  '), 'orca-dev-1')
  assert.equal(defaultTunnelName('MY_PC.corp.local'), 'orca-my-pc-corp-local')
  assert.ok(defaultTunnelName('a'.repeat(80)).length <= 40)
  assert.equal(validateTunnelName(defaultTunnelName('---')), 'orca-desktop')

  let cliCalled = false
  const tunnel = controller(
    async () => result(),
    () => {
      throw new Error('must not launch')
    },
    async () => {
      cliCalled = true
      return 'signed in'
    }
  )
  const badRes = await tunnel.connectNamed({ name: 'INVALID_NAME!' })
  assert.ok(badRes.error)
  assert.equal(cliCalled, false)
  assert.equal(tunnel.status().active, false)

  // Non-404 show error must not attempt to create
  const calls = []
  const authFailTunnel = controller(
    async () => result(),
    () => {
      throw new Error('must not launch')
    },
    async (args) => {
      calls.push(args)
      if (args[0] === 'user') return 'signed in'
      if (args[0] === 'show') {
        throw Object.assign(new Error('denied'), { stderr: 'Access denied' })
      }
      throw new Error(`Unexpected: ${args.join(' ')}`)
    }
  )
  const denied = await authFailTunnel.connectNamed('orca-valid-1')
  assert.match(denied.error, /访问被拒绝/)
  assert.deepEqual(calls, [
    ['user', 'show'],
    ['show', 'orca-valid-1', '--json']
  ])

  // Existing tunnel with anonymous accessControl must be refused
  const anonTunnel = controller(
    async () => result(),
    () => {
      throw new Error('must not launch')
    },
    async (args) => {
      if (args[0] === 'user') return 'signed in'
      if (args[0] === 'show') {
        return JSON.stringify({
          tunnel: {
            tunnelId: 'orca-public-1.asse',
            ports: [{ portNumber: 6768, protocol: 'http' }],
            accessControl: [{ type: 'Anonymous', scopes: ['connect'] }]
          }
        })
      }
      throw new Error(`Unexpected: ${args.join(' ')}`)
    }
  )
  const refused = await anonTunnel.connectNamed('orca-public-1')
  assert.match(refused.error, /匿名访问/)
  assert.equal(anonTunnel.status().active, false)
})

test('startNamed starts quietly without token or QR, connectNamed mints pairingCode & tokenExpiresAt, and statusKind/mode stay accurate', async () => {
  const name = 'orca-quiet-day2'
  const namedHost = 'quiet777-6768.asse.devtunnels.ms'
  const fullId = `${name}.asse`
  const expSec = 4102444800
  const quietJwt = token({ tunnelId: name, clusterId: 'asse', exp: expSec })
  let starts = 0
  const cliCalls = []
  const child = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    kill() {
      this.emit('close', 0)
      return true
    }
  })
  const tunnel = controller(
    async () => result(),
    () => {
      starts++
      queueMicrotask(() => {
        child.stdout.emit('data', `Connect via browser: https://${namedHost}\r\n`)
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${fullId}\r\n`)
      })
      return child
    },
    async (args) => {
      cliCalls.push(args)
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') {
        return JSON.stringify({
          tunnel: {
            tunnelId: fullId,
            ports: [{ portNumber: 6768, protocol: 'http' }],
            accessControl: []
          }
        })
      }
      if (args[0] === 'port' && args[1] === 'show') {
        return privatePortShow(fullId)
      }
      if (args[0] === 'token') {
        return JSON.stringify({ token: quietJwt })
      }
      throw new Error(`Unexpected: ${args.join(' ')}`)
    }
  )

  assert.equal(tunnel.status().statusKind, 'stopped')
  assert.equal(tunnel.status().mode, null)
  assert.equal(tunnel.status().state, '未开启')
  assert.equal(tunnel.status().tokenExpiresAt, null)

  const started = await tunnel.startNamed({ name })
  assert.equal(started.namedTunnel, name)
  assert.equal(started.tunnelUrl, `https://${namedHost}`)
  assert.equal(started.tunnelId, fullId)
  assert.equal('bits' in started, false)
  assert.equal('pairingCode' in started, false)
  assert.equal('tokenExpiresAt' in started, false)
  assert.equal(starts, 1)
  assert.equal(
    cliCalls.some((args) => args[0] === 'token'),
    false
  )

  const st = tunnel.status()
  assert.equal(st.statusKind, 'running')
  assert.equal(st.mode, 'named')
  assert.equal(st.state, '运行中')
  assert.equal(st.tokenExpiresAt, null)

  // On-demand QR reuses running named tunnel and mints 24h connect token
  const qrResult = await tunnel.connectNamed({ name, showQr: true })
  assert.equal(starts, 1)
  assert.equal(qrResult.sessionId, started.sessionId)
  assert.ok(qrResult.bits && qrResult.size > 21)
  assert.equal(qrResult.pairingCode, connectPayload(localOffer(result()), namedHost, quietJwt, fullId))
  assert.equal(qrResult.tokenExpiresAt, expSec * 1000)
  assert.equal(tunnel.status().tokenExpiresAt, expSec * 1000)

  // Pre-flight invalid name must NOT poison the healthy running tunnel
  const badName = await tunnel.connectNamed({ name: 'BAD NAME!' })
  assert.ok(badName.error)
  assert.equal(tunnel.status().statusKind, 'running')
  assert.equal(tunnel.status().mode, 'named')
  assert.equal(tunnel.status().state, '运行中')

  // connect() must refuse to hijack a running named tunnel and must NOT poison its status
  const collision = await tunnel.connect()
  assert.match(collision.error, /固定连接/)
  assert.equal(tunnel.status().statusKind, 'running')
  assert.equal(tunnel.status().mode, 'named')
  assert.equal(tunnel.status().state, '运行中')

  tunnel.stop()
  assert.equal(tunnel.status().statusKind, 'stopped')
  assert.equal(tunnel.status().mode, null)
  assert.equal(tunnel.status().state, '未开启')
  assert.equal(tunnel.status().tokenExpiresAt, null)
})

test('stopAndSwitch cleanly switches between named and ephemeral modes, and login reports neutral resume state', async () => {
  const name = 'orca-switch-box'
  const namedHost = 'sw111111-6768.use.devtunnels.ms'
  const ephemHost = 'ep222222-6768.use.devtunnels.ms'
  const ephemTarget = 'ep222222.use'
  const ephemJwt = token({ tunnelId: 'ep222222', clusterId: 'use' })
  const namedJwt = token({ tunnelId: name, clusterId: 'use' })
  let killed = 0
  const tunnel = controller(
    async () => result(),
    (_port, tunnelName) => {
      const child = Object.assign(new EventEmitter(), {
        stdout: new EventEmitter(),
        stderr: new EventEmitter(),
        kill() {
          killed++
          queueMicrotask(() => this.emit('close', 0))
          return true
        }
      })
      queueMicrotask(() => {
        if (tunnelName) {
          child.stdout.emit('data', `https://${namedHost}\r\n`)
          child.stdout.emit('data', `Ready to accept connections for tunnel: ${name}.use\r\n`)
        } else {
          child.stdout.emit('data', `https://${ephemHost}\r\n`)
          child.stdout.emit('data', `Ready to accept connections for tunnel: ${ephemTarget}\r\n`)
        }
      })
      return child
    },
    async (args) => {
      if (args[0] === 'user' && args[1] === 'login') return 'ok'
      if (args[0] === 'user') return 'signed in'
      if (args[0] === 'show') {
        return JSON.stringify({
          tunnel: {
            tunnelId: `${name}.use`,
            ports: [{ portNumber: 6768, protocol: 'http' }],
            accessControl: []
          }
        })
      }
      if (args[0] === 'port' && args[1] === 'show') {
        return privatePortShow(args[2])
      }
      if (args[0] === 'token') {
        return JSON.stringify({ token: args[1] === ephemTarget ? ephemJwt : namedJwt })
      }
      throw new Error(`Unexpected: ${args.join(' ')}`)
    }
  )

  // Login completion must NOT hardcode legacy button copy
  const loginRes = await tunnel.login()
  assert.equal(loginRes.signedIn, true)
  assert.equal(tunnel.status().state, '登录已完成，正在继续开启连接…')
  assert.doesNotMatch(tunnel.status().state, /连接手机/)

  // Start named tunnel -> switch to ephemeral with stopAndSwitch
  const namedRes = await tunnel.startNamed({ name })
  assert.ok(namedRes.sessionId)
  assert.equal(tunnel.status().mode, 'named')

  const ephemRes = await tunnel.connect({ stopAndSwitch: true })
  assert.ok(ephemRes.bits)
  assert.equal(killed, 1)
  assert.equal(tunnel.status().mode, 'ephemeral')
  assert.equal(tunnel.status().statusKind, 'running')
  assert.equal(tunnel.status().state, '运行中（临时连接）')

  // Switch back to named with stopAndSwitch and verify symmetric conflict guard
  const conflict = await tunnel.connectNamed({ name })
  assert.match(conflict.error, /临时连接/)
  assert.equal(tunnel.status().mode, 'ephemeral')

  const backRes = await tunnel.connectNamed({ name, showQr: true, stopAndSwitch: true })
  assert.ok(backRes.sessionId)
  assert.ok(backRes.pairingCode.startsWith('orca-devtunnel:v2:'))
  assert.equal(killed, 2)
  assert.equal(tunnel.status().mode, 'named')
  assert.equal(tunnel.status().statusKind, 'running')
  assert.equal(tunnel.status().state, '运行中')

  tunnel.stop()
})

test('stop() clears stale failure state after an error', async () => {
  const { tunnel } = simulated(async () => 'not logged in')
  const failRes = await tunnel.connect()
  assert.equal(failRes.login, true)
  assert.equal(tunnel.status().statusKind, 'auth_required')
  assert.equal(tunnel.status().login, true)

  const cleared = tunnel.stop()
  assert.equal(cleared.statusKind, 'stopped')
  assert.equal(cleared.state, '未开启')
  assert.equal(cleared.login, false)
})

test('parseCliJson handles CLI banners with {options}, unmatched braces, and nested JSON objects', () => {
  assert.deepEqual(
    parseCliJson(
      'Welcome! Usage: devtunnel {command} [options]\r\nTip: {foo} and {unclosed\r\n{"tunnel":{"tunnelId":"a.use","note":"brace } inside string"}}'
    ),
    { tunnel: { tunnelId: 'a.use', note: 'brace } inside string' } }
  )
  assert.deepEqual(
    parseCliJson('Notice: pass {} for defaults\n{"token":"a.b.c","scope":"connect"}\nTrailing {note}'),
    { token: 'a.b.c', scope: 'connect' }
  )
  assert.throws(() => parseCliJson('Only {not: json} and {bad}'))
})

test('diagnostic recognizes AADSTS and expired token/login/session errors as auth_required', async () => {
  for (const msg of [
    'AADSTS700082: The refresh token has expired due to inactivity.',
    'Please re-authenticate your Microsoft account.',
    'Your token has expired. Run login again.',
    'Login expired',
    'Session expired'
  ]) {
    const { tunnel } = simulated(async () => {
      throw Object.assign(new Error('auth'), { stderr: msg })
    })
    const res = await tunnel.connect()
    assert.equal(res.login, true, `expected login=true for: ${msg}`)
    assert.equal(tunnel.status().statusKind, 'auth_required')
    assert.match(res.error, /仅电脑需要登录，手机无需登录/)
  }
})

test('verifySinglePort and namedFlow fail closed on extra ports, wrong protocol, or malformed ports', async () => {
  // Direct unit checks on verifySinglePort
  assert.deepEqual(
    verifySinglePort({ ports: [{ portNumber: 6768, protocol: 'http' }] }, '6768'),
    { ok: true, needsPortCreate: false }
  )
  assert.deepEqual(verifySinglePort({ ports: [] }, '6768', { allowEmpty: true }), {
    ok: true,
    needsPortCreate: true
  })
  assert.ok(verifySinglePort({ ports: [] }, '6768', { allowEmpty: false }).error)
  assert.ok(verifySinglePort({ ports: undefined }, '6768', { allowEmpty: true }).error)
  assert.ok(verifySinglePort({ ports: '6768' }, '6768', { allowEmpty: true }).error)
  assert.match(
    verifySinglePort(
      {
        ports: [
          { portNumber: 6768, protocol: 'http' },
          { portNumber: 3000, protocol: 'http' },
          { portNumber: 8080, protocol: 'http' }
        ]
      },
      '6768',
      { allowEmpty: true }
    ).error,
    /3000、8080.*重置通道/
  )
  for (const badProto of ['https', 'auto', '', undefined, null]) {
    assert.match(
      verifySinglePort({ ports: [{ portNumber: 6768, protocol: badProto }] }, '6768').error,
      /协议不符合安全要求/
    )
  }

  // End-to-end namedFlow refuses extra foreign port without launching host
  let launched = false
  const extraPortTunnel = controller(
    async () => result(),
    () => {
      launched = true
      throw new Error('must not launch')
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') {
        return JSON.stringify({
          tunnel: {
            tunnelId: 'orca-extra.use',
            accessControl: [],
            ports: [
              { portNumber: 6768, protocol: 'http' },
              { portNumber: 9222, protocol: 'http' }
            ]
          }
        })
      }
      throw new Error(`Unexpected: ${args.join(' ')}`)
    }
  )
  const extraRes = await extraPortTunnel.connectNamed('orca-extra')
  assert.match(extraRes.error, /9222.*重置通道/)
  assert.equal(launched, false)
  assert.equal(extraPortTunnel.status().active, false)

  // End-to-end namedFlow refuses wrong protocol (https) without launching host
  const wrongProtoTunnel = controller(
    async () => result(),
    () => {
      launched = true
      throw new Error('must not launch')
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') {
        return JSON.stringify({
          tunnel: {
            tunnelId: 'orca-https.use',
            accessControl: [],
            ports: [{ portNumber: 6768, protocol: 'https' }]
          }
        })
      }
      throw new Error(`Unexpected: ${args.join(' ')}`)
    }
  )
  const protoRes = await wrongProtoTunnel.connectNamed('orca-https')
  assert.match(protoRes.error, /须为 http/)
  assert.equal(launched, false)
})

test('verifyStrictPrivateAcl fails closed on tunnel and port non-deny ACLs or missing accessControl', async () => {
  // Valid private configurations: empty tunnel ACL, omitted/empty/deny-only port ACL
  assert.equal(
    verifyStrictPrivateAcl({
      tunnelId: 'a.use',
      accessControl: [],
      ports: [{ portNumber: 6768, protocol: 'http' }]
    }),
    null
  )
  assert.equal(
    verifyStrictPrivateAcl({
      tunnelId: 'a.use',
      accessControl: [{ type: 'Anonymous', isDeny: true, scopes: ['connect'] }],
      ports: [
        {
          portNumber: 6768,
          protocol: 'http',
          accessControl: [{ type: 'Organization', isDeny: true, scopes: ['connect'] }]
        }
      ]
    }),
    null
  )

  // Missing or non-array top-level accessControl -> fail closed
  for (const badInfo of [
    null,
    {},
    { tunnelId: 'a.use' },
    { tunnelId: 'a.use', accessControl: null },
    { tunnelId: 'a.use', accessControl: {} },
    { tunnelId: 'a.use', accessControl: 'none' }
  ]) {
    assert.ok(verifyStrictPrivateAcl(badInfo), `expected fail-closed for ${JSON.stringify(badInfo)}`)
  }

  // Any non-deny tunnel-level ACE -> fail closed
  for (const [ace, expected] of [
    [{ type: 'Anonymous', scopes: ['connect'] }, /匿名访问/],
    [{ type: 'Organization', subjects: ['tenant-1'], scopes: ['connect'] }, /组织或租户/],
    [{ type: 'Org', subjects: ['tenant-1'], scopes: ['connect'] }, /组织或租户/],
    [{ type: 'Tenant', subjects: ['tenant-1'], scopes: ['connect'] }, /组织或租户/],
    [{ type: 'Users', subjects: ['bob@example.com'], scopes: ['connect'] }, /非仅本人/],
    [{ type: 'Groups', subjects: ['eng-all'], scopes: ['connect'] }, /非仅本人/],
    [{ type: 'Domains', subjects: ['contoso.com'], scopes: ['connect'] }, /非仅本人/],
    [{ type: 'IPAddressRanges', subjects: ['0.0.0.0/0'], scopes: ['connect'] }, /非仅本人/],
    [{ scopes: ['connect'] }, /未知访问控制规则/],
    ['bad-entry', /格式异常/]
  ]) {
    const err = verifyStrictPrivateAcl({
      tunnelId: 'a.use',
      accessControl: [ace],
      ports: [{ portNumber: 6768, protocol: 'http' }]
    })
    assert.match(err, expected)
    assert.doesNotMatch(err, /tenant-1|bob@example\.com|eng-all|contoso\.com/)
  }

  // Port-level non-deny ACE or malformed port.accessControl -> fail closed
  for (const [portAcl, expected] of [
    [[{ type: 'Anonymous', scopes: ['connect'] }], /端口 6768已开启匿名访问/],
    [[{ type: 'Organization', subjects: ['msft'], scopes: ['connect'] }], /端口 6768已对组织或租户/],
    [[{ type: 'Users', subjects: ['other@example.com'], scopes: ['connect'] }], /端口 6768存在非仅本人/],
    ['not-an-array', /端口访问控制列表/]
  ]) {
    const err = verifyStrictPrivateAcl({
      tunnelId: 'a.use',
      accessControl: [],
      ports: [{ portNumber: 6768, protocol: 'http', accessControl: portAcl }]
    })
    assert.match(err, expected)
    assert.doesNotMatch(err, /msft|other@example\.com/)
  }
})

test('post-setup show re-verification and ephemeral/refresh tamper checks fail closed', async () => {
  // Case 1: existing empty named tunnel adds port, then post-setup show catches unsafe port ACL -> refuses to host
  let launched = false
  let showCount = 0
  const cliCalls = []
  const postSetupFail = controller(
    async () => result(),
    () => {
      launched = true
      throw new Error('must not launch')
    },
    async (args) => {
      cliCalls.push(args)
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') {
        showCount++
        if (showCount === 1) {
          return JSON.stringify({
            tunnel: { tunnelId: 'orca-empty.use', ports: [], accessControl: [] }
          })
        }
        return JSON.stringify({
          tunnel: {
            tunnelId: 'orca-empty.use',
            accessControl: [],
            ports: [
              {
                portNumber: 6768,
                protocol: 'http',
                accessControl: [{ type: 'Anonymous', scopes: ['connect'] }]
              }
            ]
          }
        })
      }
      if (args[0] === 'port') return JSON.stringify({ portNumber: 6768, protocol: 'http' })
      throw new Error(`Unexpected: ${args.join(' ')}`)
    }
  )
  const postRes = await postSetupFail.startNamed({ name: 'orca-empty' })
  assert.match(postRes.error, /端口 6768已开启匿名访问/)
  assert.equal(launched, false)
  assert.deepEqual(cliCalls, [
    ['user', 'show'],
    ['show', 'orca-empty', '--json'],
    ['port', 'create', 'orca-empty', '-p', '6768', '--protocol', 'http', '--json'],
    ['show', 'orca-empty', '--json']
  ])

  // Case 2: ephemeral connect() stops host and refuses token when show detects org-wide ACL
  let killed = 0
  const ephemChild = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    kill() {
      killed++
      this.emit('close', 0)
      return true
    }
  })
  const ephemUnsafe = controller(
    async () => result(),
    () => {
      queueMicrotask(() => {
        ephemChild.stdout.emit('data', `https://${host}/\r\n`)
        ephemChild.stdout.emit('data', 'Ready to accept connections for tunnel: sample.use\r\n')
      })
      return ephemChild
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') {
        return JSON.stringify({
          tunnel: {
            tunnelId: 'sample.use',
            ports: [{ portNumber: 6768, protocol: 'http' }],
            accessControl: [{ type: 'Organization', scopes: ['connect'] }]
          }
        })
      }
      throw new Error(`must not mint token: ${args.join(' ')}`)
    }
  )
  const ephemRes = await ephemUnsafe.connect()
  assert.match(ephemRes.error, /组织或租户/)
  assert.equal(killed, 1)
  assert.equal(ephemUnsafe.status().active, false)

  // Case 3: running named tunnel tampered out-of-band is stopped on refresh
  let tamper = false
  let namedKills = 0
  const namedChild = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    kill() {
      namedKills++
      this.emit('close', 0)
      return true
    }
  })
  const namedTamper = controller(
    async () => result(),
    () => {
      queueMicrotask(() => {
        namedChild.stdout.emit('data', 'https://tamper1-6768.use.devtunnels.ms/\r\n')
        namedChild.stdout.emit('data', 'Ready to accept connections for tunnel: orca-tamper.use\r\n')
      })
      return namedChild
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') {
        return JSON.stringify({
          tunnel: {
            tunnelId: 'orca-tamper.use',
            accessControl: tamper ? [{ type: 'Anonymous', scopes: ['connect'] }] : [],
            ports: [{ portNumber: 6768, protocol: 'http' }]
          }
        })
      }
      if (args[0] === 'port' && args[1] === 'show') {
        return privatePortShow('orca-tamper.use')
      }
      throw new Error(`Unexpected: ${args.join(' ')}`)
    }
  )
  const started = await namedTamper.startNamed({ name: 'orca-tamper' })
  assert.ok(started.sessionId)
  assert.equal(namedTamper.status().securityVerified, true)
  assert.equal(namedTamper.status().signedInAccount, 'user@example.com')
  assert.equal(namedTamper.status().signedInProvider, 'Microsoft')

  tamper = true
  const refreshRes = await namedTamper.connectNamed({ name: 'orca-tamper', showQr: true })
  assert.match(refreshRes.error, /匿名访问/)
  assert.equal(namedKills, 1)
  assert.equal(namedTamper.status().active, false)
  assert.equal(namedTamper.status().securityVerified, false)
})

test('connectTokenClaims enforces strict scope, exp, nbf, iat, and exact port bounds', () => {
  const offer = localOffer(result())
  const nowSec = Math.floor(Date.now() / 1000)

  // Valid string/array single-port claims and valid nbf/iat
  assert.ok(
    connectTokenClaims(
      offer,
      host,
      token({ portNumber: '6768', tunnelPorts: ['6768'], nbf: nowSec - 10, iat: nowSec - 10 })
    )
  )
  assert.ok(connectTokenClaims(offer, host, token({ tunnelPorts: [6768], scopes: ['connect'] })))

  for (const bad of [
    { scp: 'connect host' },
    { scp: 'host' },
    { scp: ['connect'] },
    { scopes: ['connect', 'host'] },
    { scopes: [] },
    { exp: -1 },
    { exp: nowSec - 5 },
    { exp: 9999999999999 },
    { exp: '4102444800' },
    { nbf: nowSec + 600 },
    { nbf: -5 },
    { nbf: '1000' },
    { iat: 4102444801 },
    { portNumber: '' },
    { portNumber: null },
    { portNumber: '06768' },
    { portNumber: 6769 },
    { tunnelPorts: [] },
    { tunnelPorts: [6768, 6768] },
    { tunnelPorts: ['6768', '7000'] },
    { tunnelPorts: '' }
  ]) {
    assert.throws(
      () => connectTokenClaims(offer, host, token(bad)),
      `expected reject for claims: ${JSON.stringify(bad)}`
    )
  }
})

test('parseSignedInAccount parses accounts/providers and rejects empty or unknown user output', async () => {
  assert.deepEqual(parseSignedInAccount('Logged in as user@example.com using Microsoft.'), {
    signedIn: true,
    account: 'user@example.com',
    provider: 'Microsoft'
  })
  assert.deepEqual(
    parseSignedInAccount(
      'You are using an older version.\r\nLogged in as octocat using GitHub.\r\n'
    ),
    { signedIn: true, account: 'octocat', provider: 'GitHub' }
  )
  assert.equal(parseSignedInAccount(''), null)
  assert.equal(parseSignedInAccount('Welcome to dev tunnels!\r\nPlease update.'), null)
  assert.ok(parseSignedInAccount('Not logged in.').error)
  assert.ok(parseSignedInAccount('Logged out').error)

  // Unknown user show output must fail closed rather than proceed
  let launched = false
  const unknownUser = controller(
    async () => result(),
    () => {
      launched = true
      throw new Error('must not launch')
    },
    async () => 'Welcome to dev tunnels! Unknown status.'
  )
  const res = await unknownUser.connect()
  assert.match(res.error, /未读取到当前电脑的微软登录状态/)
  assert.equal(launched, false)
})

test('executable rejects relative, dot, drive-relative, traversal, and UNC PATH entries', () => {
  const present = new Set([
    'C:\\Tools\\devtunnel.exe',
    'C:\\Users\\alice\\AppData\\Local\\Microsoft\\WinGet\\Links\\orca.exe',
    '.\\devtunnel.exe',
    '\\Windows\\devtunnel.exe',
    '\\\\evil\\share\\devtunnel.exe',
    'C:\\Tools\\..\\Evil\\devtunnel.exe'
  ])
  const exists = (p) => present.has(p)

  // Poisoned relative / UNC / traversal entries before legitimate drive-rooted PATH entry must be skipped
  const resolved = executable('devtunnel.exe', {
    platform: 'win32',
    env: {
      PATH: '.;relative\\bin;\\Windows;\\\\evil\\share;C:\\Tools\\..\\Evil;"C:\\Tools"'
    },
    exists
  })
  assert.equal(resolved, 'C:\\Tools\\devtunnel.exe')

  // Fallback to well-known WinGet Links via LOCALAPPDATA when PATH is empty
  const wingetOrca = executable('orca.exe', {
    platform: 'win32',
    env: { PATH: '', LOCALAPPDATA: 'C:\\Users\\alice\\AppData\\Local' },
    exists
  })
  assert.equal(wingetOrca, 'C:\\Users\\alice\\AppData\\Local\\Microsoft\\WinGet\\Links\\orca.exe')

  // Rejects only-relative/UNC PATH and unsafe executable names
  assert.throws(() =>
    executable('devtunnel.exe', {
      platform: 'win32',
      env: { PATH: '.;\\Windows;\\\\evil\\share' },
      exists
    })
  )
  assert.throws(() =>
    executable('..\\devtunnel.exe', { platform: 'win32', env: { PATH: 'C:\\Tools' }, exists })
  )
})

test('resetNamed stops running host (with forceKill fallback), deletes tunnel, and handles not found', async () => {
  const name = 'orca-reset-box'
  const cliCalls = []
  const killedPids = []
  let deleteNotFound = false
  let stuckChild = false

  const tunnel = controller(
    async () => result(),
    () => {
      const child = Object.assign(new EventEmitter(), {
        pid: 42424,
        stdout: new EventEmitter(),
        stderr: new EventEmitter(),
        kill() {
          if (!stuckChild) {
            queueMicrotask(() => this.emit('close', 0))
            return true
          }
          return false
        }
      })
      queueMicrotask(() => {
        child.stdout.emit('data', 'https://rst12345-6768.use.devtunnels.ms/\r\n')
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${name}.use\r\n`)
      })
      return child
    },
    async (args) => {
      cliCalls.push(args)
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') return privateShow(`${name}.use`)
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow(`${name}.use`)
      if (args[0] === 'delete') {
        if (deleteNotFound) {
          throw Object.assign(new Error('not found'), { stderr: 'Tunnel not found' })
        }
        return 'Deleted'
      }
      throw new Error(`Unexpected: ${args.join(' ')}`)
    },
    async () => ({ ok: true, result: { devices: [] } }),
    async (pid) => {
      killedPids.push(pid)
    }
  )

  await tunnel.startNamed({ name })
  assert.equal(tunnel.status().active, true)

  // Invalid tunnel name does not disturb running session
  const invalid = await tunnel.resetNamed({ name: 'BAD_NAME' })
  assert.ok(invalid.error)
  assert.equal(tunnel.status().active, true)

  // Valid reset stops active host and deletes named tunnel with --force
  const resetOk = await tunnel.resetNamed({ name })
  assert.deepEqual(resetOk, { ok: true, tunnelName: name, alreadyAbsent: false })
  assert.equal(tunnel.status().active, false)
  assert.equal(tunnel.status().statusKind, 'stopped')
  assert.deepEqual(cliCalls.at(-1), ['delete', name, '--force'])

  // Resetting when tunnel is already absent succeeds cleanly
  deleteNotFound = true
  const resetAbsent = await tunnel.resetNamed({ name })
  assert.deepEqual(resetAbsent, { ok: true, tunnelName: name, alreadyAbsent: true })

  // When kill() returns false, fallback killPid is invoked with child pid
  stuckChild = true
  await tunnel.startNamed({ name })
  tunnel.stop()
  assert.deepEqual(killedPids, [42424])
})

test('devices and revokeDevice validate IDs, strip secrets, and never poison tunnel status', async () => {
  const orcaCalls = []
  let failOrca = false
  const tunnel = controller(
    async () => result(),
    () => {
      const child = Object.assign(new EventEmitter(), {
        stdout: new EventEmitter(),
        stderr: new EventEmitter(),
        kill() {
          this.emit('close', 0)
          return true
        }
      })
      queueMicrotask(() => {
        child.stdout.emit('data', 'https://dev12345-6768.use.devtunnels.ms/\r\n')
        child.stdout.emit('data', 'Ready to accept connections for tunnel: orca-dev.use\r\n')
      })
      return child
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') return privateShow('orca-dev.use')
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow('orca-dev.use')
      throw new Error(`Unexpected: ${args.join(' ')}`)
    },
    async (args) => {
      orcaCalls.push(args)
      if (failOrca) {
        throw new Error('sensitive stderr secret')
      }
      if (args[1] === 'devices') {
        return {
          ok: true,
          result: {
            devices: [
              {
                deviceId: 'c8e3c970-6ef5-4b8b-ae83-a9aa017c449d',
                name: `iPhone ${mobile.deviceToken}`,
                scope: 'mobile',
                pairedAt: 1797749366595,
                lastSeenAt: 1797763832412,
                deviceToken: mobile.deviceToken,
                publicKeyB64: mobile.publicKeyB64
              },
              {
                deviceId: '--bad-flag',
                name: 'Injected',
                scope: 'mobile'
              }
            ]
          }
        }
      }
      if (args[1] === 'revoke') {
        return { ok: true }
      }
      throw new Error(`Unexpected orca args: ${args.join(' ')}`)
    }
  )

  await tunnel.startNamed({ name: 'orca-dev' })
  assert.equal(tunnel.status().statusKind, 'running')

  const listed = await tunnel.devices()
  assert.equal(listed.devices.length, 1)
  assert.deepEqual(Object.keys(listed.devices[0]).sort(), [
    'deviceId',
    'lastSeenAt',
    'name',
    'pairedAt',
    'scope'
  ])
  assert.doesNotMatch(JSON.stringify(listed), new RegExp(mobile.deviceToken))
  assert.doesNotMatch(JSON.stringify(listed), /publicKeyB64/)
  assert.deepEqual(orcaCalls[0], ['pair', 'devices', '--environment', 'local', '--json'])

  // Invalid device IDs rejected without calling CLI
  for (const badId of ['', '   ', '--help', '../etc', 'id with space', 'a;whoami']) {
    const res = await tunnel.revokeDevice({ deviceId: badId })
    assert.ok(res.error, `expected error for deviceId=${badId}`)
  }
  assert.equal(orcaCalls.length, 1)

  const revoked = await tunnel.revokeDevice({
    deviceId: 'c8e3c970-6ef5-4b8b-ae83-a9aa017c449d'
  })
  assert.deepEqual(revoked, { ok: true, deviceId: 'c8e3c970-6ef5-4b8b-ae83-a9aa017c449d' })
  assert.deepEqual(orcaCalls[1], [
    'pair',
    'revoke',
    'c8e3c970-6ef5-4b8b-ae83-a9aa017c449d',
    '--environment',
    'local',
    '--json'
  ])

  // CLI failure in devices/revoke must not poison running tunnel status or leak stderr
  failOrca = true
  const errDevices = await tunnel.devices()
  assert.ok(errDevices.error && !errDevices.error.includes('sensitive'))
  assert.equal(tunnel.status().statusKind, 'running')
  tunnel.stop()
})

test('redactSensitive strips JWTs, pairing codes, deviceTokens, publicKeyB64, and auth headers', () => {
  const jwt = token()
  const v2 = connectPayload(localOffer(result()), host, jwt)
  const sample = [
    `payload=${v2}`,
    `url=orca://pair?code=abcDEF123_-xyz`,
    `jwt=${jwt}`,
    `tok=${mobile.deviceToken}`,
    `pub=${mobile.publicKeyB64}`,
    `X-Tunnel-Authorization: tunnel ${jwt}`,
    `Authorization: Bearer ${jwt}`,
    'HTTP 502'
  ].join('\n')
  const clean = redactSensitive(sample)
  assert.doesNotMatch(clean, /orca-devtunnel:v2:/)
  assert.doesNotMatch(clean, /orca:\/\/pair\?code=/)
  assert.doesNotMatch(clean, /fake\./)
  assert.doesNotMatch(clean, new RegExp(mobile.deviceToken))
  assert.doesNotMatch(clean, /AQEBAQEBAQEBAQ/)
  assert.match(clean, /HTTP 502/)
})

test('panel/index.html passes script syntax, DOM ID integrity, and watchdog/security invariants', () => {
  const htmlPath = fileURLToPath(new URL('./panel/index.html', import.meta.url))
  const html = readFileSync(htmlPath, 'utf8')
  const scriptMatch = /<script>([\s\S]*?)<\/script>/i.exec(html)
  assert.ok(scriptMatch, 'expected inline <script> block in panel/index.html')
  const script = scriptMatch[1]

  // Valid JavaScript syntax
  assert.doesNotThrow(() => new Function(script))

  // Zero unsafe HTML sinks or blocking dialogs
  assert.doesNotMatch(script, /\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/)
  assert.doesNotMatch(script, /\b(?:window\.)?confirm\s*\(/)

  // Zero localStorage writes inside render()
  const renderMatch = /function render\([\s\S]*?\n      \}/m.exec(script)
  assert.ok(renderMatch, 'expected render() function')
  assert.doesNotMatch(renderMatch[0], /localStorage\.setItem/)

  // refresh() must NOT poll devices()
  const refreshMatch = /async function refresh\([\s\S]*?\n      \}/m.exec(script)
  assert.ok(refreshMatch, 'expected refresh() function')
  assert.doesNotMatch(refreshMatch[0], /'devices'|"devices"/)

  // Copy full pairing code confirmation box is hidden by default in HTML
  assert.match(html, /id="copyCodeConfirmBox"[^>]*\bhidden\b/)

  // Every el('...') DOM ID referenced by script must exist in HTML
  const definedIds = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]))
  const referencedIds = [...new Set([...script.matchAll(/\bel\('([^']+)'\)/g)].map((m) => m[1]))]
  assert.ok(referencedIds.length > 0)
  for (const id of referencedIds) {
    assert.ok(definedIds.has(id), `panel/index.html missing DOM element id="${id}"`)
  }
})

test('devtunnel port show catches port-level ACLs omitted by devtunnel show and fails closed on missing/invalid port ACL', async () => {
  // Direct unit checks on verifyStrictPortShow
  assert.equal(verifyStrictPortShow(privatePortShow('orca-live.asse', 6768), '6768'), null)
  assert.equal(
    verifyStrictPortShow(
      privatePortShow('orca-live.asse', 6768, {
        accessControl: [{ type: 'Anonymous', isDeny: true, scopes: ['connect'] }]
      }),
      '6768'
    ),
    null
  )
  assert.match(
    verifyStrictPortShow(
      privatePortShow('orca-live.asse', 6768, {
        accessControl: [{ type: 'Anonymous', scopes: ['connect'] }]
      }),
      '6768'
    ),
    /端口 6768已开启匿名访问/
  )
  assert.match(
    verifyStrictPortShow(
      privatePortShow('orca-live.asse', 6768, {
        accessControl: [{ type: 'Organization', subjects: ['msft'], scopes: ['connect'] }]
      }),
      '6768'
    ),
    /端口 6768已对组织或租户/
  )
  for (const badRaw of [
    'not json',
    JSON.stringify({ port: { tunnelId: 'a.asse', portNumber: 6768, protocol: 'http' } }),
    JSON.stringify({
      port: { tunnelId: 'a.asse', portNumber: 6768, protocol: 'http', accessControl: null }
    }),
    JSON.stringify({
      port: { tunnelId: 'a.asse', portNumber: 6768, protocol: 'http', accessControl: 'none' }
    }),
    JSON.stringify({
      port: { tunnelId: 'a.asse', portNumber: 6769, protocol: 'http', accessControl: [] }
    }),
    JSON.stringify({
      port: { tunnelId: 'a.asse', portNumber: 6768, protocol: 'https', accessControl: [] }
    })
  ]) {
    assert.ok(verifyStrictPortShow(badRaw, '6768'), `expected fail-closed for: ${badRaw}`)
  }

  // Exact real devtunnel CLI 1.0.2115 shape: show omits port.accessControl, while port show reveals anonymous/org ACL
  const realShowShape = JSON.stringify({
    tunnel: {
      tunnelId: 'orca-real-shape.asse',
      ports: [
        {
          portNumber: 6768,
          protocol: 'http',
          portUri: 'https://sample12-6768.asse.devtunnels.ms/',
          status: '0 client connections'
        }
      ],
      accessControl: []
    }
  })

  for (const [portAcl, expected] of [
    [[{ type: 'Anonymous', scopes: ['connect'] }], /端口 6768已开启匿名访问/],
    [[{ type: 'Organization', subjects: ['tenant-id'], scopes: ['connect'] }], /端口 6768已对组织或租户/]
  ]) {
    let launched = false
    const cliCalls = []
    const t = controller(
      async () => result(),
      () => {
        launched = true
        throw new Error('must not launch')
      },
      async (args) => {
        cliCalls.push(args)
        if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
        if (args[0] === 'show') return realShowShape
        if (args[0] === 'port' && args[1] === 'show') {
          return privatePortShow('orca-real-shape.asse', 6768, { accessControl: portAcl })
        }
        throw new Error(`Unexpected: ${args.join(' ')}`)
      }
    )
    const res = await t.startNamed({ name: 'orca-real-shape' })
    assert.match(res.error, expected)
    assert.equal(launched, false)
    assert.equal(t.status().active, false)
    assert.deepEqual(cliCalls, [
      ['user', 'show'],
      ['show', 'orca-real-shape', '--json'],
      ['port', 'show', 'orca-real-shape', '-p', '6768', '--json']
    ])
  }

  // Port show CLI failure fails closed and refuses to host
  let launchedOnErr = false
  const failPortShow = controller(
    async () => result(),
    () => {
      launchedOnErr = true
      throw new Error('must not launch')
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') return realShowShape
      if (args[0] === 'port' && args[1] === 'show') {
        throw Object.assign(new Error('failed'), { stderr: 'Unexpected error' })
      }
      throw new Error(`Unexpected: ${args.join(' ')}`)
    }
  )
  const errRes = await failPortShow.startNamed({ name: 'orca-real-shape' })
  assert.match(errRes.error, /无法查询通道端口访问控制信息/)
  assert.equal(launchedOnErr, false)

  // Refresh recheck catches out-of-band port-level ACL added after startup and stops running host
  let portTampered = false
  let kills = 0
  const runningChild = Object.assign(new EventEmitter(), {
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    kill() {
      kills++
      this.emit('close', 0)
      return true
    }
  })
  const portTamperTunnel = controller(
    async () => result(),
    () => {
      queueMicrotask(() => {
        runningChild.stdout.emit('data', 'https://sample12-6768.asse.devtunnels.ms/\r\n')
        runningChild.stdout.emit(
          'data',
          'Ready to accept connections for tunnel: orca-real-shape.asse\r\n'
        )
      })
      return runningChild
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') return realShowShape
      if (args[0] === 'port' && args[1] === 'show') {
        return privatePortShow('orca-real-shape.asse', 6768, {
          accessControl: portTampered ? [{ type: 'Anonymous', scopes: ['connect'] }] : []
        })
      }
      throw new Error(`Unexpected: ${args.join(' ')}`)
    }
  )
  const okStart = await portTamperTunnel.startNamed({ name: 'orca-real-shape' })
  assert.ok(okStart.sessionId)
  assert.equal(portTamperTunnel.status().securityVerified, true)

  portTampered = true
  const tamperRefresh = await portTamperTunnel.connectNamed({
    name: 'orca-real-shape',
    showQr: true
  })
  assert.match(tamperRefresh.error, /端口 6768已开启匿名访问/)
  assert.equal(kills, 1)
  assert.equal(portTamperTunnel.status().active, false)
})

function makeTempStore(t) {
  const dir = mkdtempSync(join(tmpdir(), 'orca-custom-tunnels-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return { dir, file: join(dir, 'custom-tunnels.json') }
}

function makeFakeChild(pid = 9001, { stuckKill = false } = {}) {
  const child = Object.assign(new EventEmitter(), {
    pid,
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
    killCalls: 0,
    kill() {
      this.killCalls++
      if (stuckKill) {
        return false
      }
      queueMicrotask(() => this.emit('close', 0, null))
      return true
    }
  })
  return child
}

test('custom tunnel config validation enforces tunnel ID, port bounds, SSRF-safe loopback health URL, and Orca port/name isolation', () => {
  // Valid tunnel IDs (with and without .cluster suffix)
  assert.equal(validateCustomTunnelId('my-webhook'), 'my-webhook')
  assert.equal(validateCustomTunnelId('  my-service-01.asse  '), 'my-service-01.asse')
  for (const badId of [
    '',
    'ab',
    '-leading-dash',
    'trailing-dash-',
    'UpperCase',
    'has space',
    'semi;colon',
    'two..dots',
    'a.b.c',
    'a'.repeat(61),
    'valid-name.-bad'
  ]) {
    assert.throws(() => validateCustomTunnelId(badId), `expected reject for tunnelId=${badId}`)
  }

  // Ports 1024..65535 only
  assert.equal(validateCustomPort(8080), 8080)
  assert.equal(validateCustomPort('3000'), 3000)
  for (const badPort of [0, 80, 443, 1023, 65536, -1, 8080.5, '08080', '8080abc', '', null]) {
    assert.throws(() => validateCustomPort(badPort), `expected reject for port=${badPort}`)
  }

  // Loopback-only SSRF-proof health URLs matching port
  assert.equal(validateLocalHealthUrl('', 8080), null)
  assert.equal(validateLocalHealthUrl(null, 8080), null)
  assert.equal(
    validateLocalHealthUrl('http://127.0.0.1:8080/health?ok=1', 8080),
    'http://127.0.0.1:8080/health?ok=1'
  )
  assert.equal(
    validateLocalHealthUrl('http://localhost:8080/healthz', 8080),
    'http://localhost:8080/healthz'
  )
  for (const badUrl of [
    'https://127.0.0.1:8080/health',
    'http://example.com:8080/health',
    'http://169.254.169.254:8080/latest/meta-data',
    'http://0.0.0.0:8080/health',
    'http://[::1]:8080/health',
    'http://127.0.0.1:9090/health',
    'http://127.0.0.1/health',
    'http://user:pass@127.0.0.1:8080/health',
    'file:///etc/passwd'
  ]) {
    assert.throws(
      () => validateLocalHealthUrl(badUrl, 8080),
      `expected SSRF/invalid reject for healthUrl=${badUrl}`
    )
  }

  // Defaults to private + autoRestart=true
  const defaults = validateCustomTunnelConfig({
    label: 'Webhook Local',
    tunnelId: 'my-webhook-svc',
    port: 8080
  })
  assert.equal(defaults.accessMode, 'private')
  assert.equal(defaults.autoRestart, true)
  assert.equal(defaults.healthUrl, null)
  assert.ok(defaults.id)

  // Hard block anonymous access on Orca RPC port 6768 and any dynamically detected Orca port
  assert.throws(
    () =>
      validateCustomTunnelConfig({
        label: 'Bad Anon',
        tunnelId: 'bad-anon',
        port: 6768,
        accessMode: 'anonymous'
      }),
    /安全限制/
  )
  assert.throws(
    () =>
      validateCustomTunnelConfig(
        {
          label: 'Bad Dynamic Orca Port',
          tunnelId: 'bad-anon-2',
          port: 6770,
          accessMode: 'anonymous'
        },
        { blockedPorts: new Set([6768, 6770]) }
      ),
    /安全限制/
  )

  // Block collision with primary mobile tunnel name (even with .cluster suffix)
  assert.throws(
    () =>
      validateCustomTunnelConfig(
        {
          label: 'Collision',
          tunnelId: 'orca-desktop.asse',
          port: 8080,
          accessMode: 'private'
        },
        { primaryNames: new Set(['orca-desktop']) }
      ),
    /主通道冲突/
  )
})

test('custom tunnel persistence performs atomic writes, roundtrips cleanly, and survives corrupt JSON', (t) => {
  const { dir, file } = makeTempStore(t)

  // Path helper uses Windows LOCALAPPDATA safely
  assert.equal(
    defaultStorePath({
      platform: 'win32',
      env: { LOCALAPPDATA: 'C:\\Users\\alice\\AppData\\Local' },
      home: 'C:\\Users\\alice'
    }),
    join('C:\\Users\\alice\\AppData\\Local', 'orca-devtunnel-plugin', 'custom-tunnels.json')
  )

  // Missing file -> clean empty list
  assert.deepEqual(loadCustomTunnels(file), { tunnels: [], warning: null })

  // Save & reload roundtrip with no leftover temp files
  const items = [
    validateCustomTunnelConfig({
      id: 'svc-1',
      label: 'Bot Webhook',
      tunnelId: 'sample-webhook.asse',
      port: 8080,
      accessMode: 'anonymous',
      healthUrl: 'http://127.0.0.1:8080/health',
      autoRestart: true
    }),
    validateCustomTunnelConfig({
      id: 'svc-2',
      label: 'Local API',
      tunnelId: 'sample-local-api',
      port: 3000,
      accessMode: 'private'
    })
  ]
  saveCustomTunnels(file, items)
  assert.deepEqual(readdirSync(dir), ['custom-tunnels.json'])
  assert.deepEqual(loadCustomTunnels(file), { tunnels: items, warning: null })

  // Corrupt JSON -> safe empty fallback with warning (never throws)
  writeFileSync(file, '{not valid json', 'utf8')
  const corrupt = loadCustomTunnels(file)
  assert.deepEqual(corrupt.tunnels, [])
  assert.ok(corrupt.warning)

  // Partial invalid entries -> keeps valid ones, drops invalid (e.g. anonymous on 6768)
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      tunnels: [
        items[0],
        { id: 'bad', label: 'Unsafe', tunnelId: 'unsafe', port: 6768, accessMode: 'anonymous' }
      ]
    }),
    'utf8'
  )
  const partial = loadCustomTunnels(file)
  assert.equal(partial.tunnels.length, 1)
  assert.equal(partial.tunnels[0].id, 'svc-1')
  assert.ok(partial.warning)
})

test('custom tunnel lifecycle supports new private/anonymous creation, existing tunnel reuse, and fail-closed ACL checks', async (t) => {
  const { file } = makeTempStore(t)
  const cliCalls = []
  const remoteTunnels = new Map([
    [
      'existing-bot.asse',
      {
        tunnelId: 'existing-bot.asse',
        ports: [
          {
            portNumber: 8081,
            protocol: 'http',
            portUri: 'https://bot12345-8081.asse.devtunnels.ms/'
          }
        ],
        accessControl: [{ type: 'Anonymous', scopes: ['connect'] }],
        portAccessControl: []
      }
    ]
  ])

  const manager = createCustomManager({
    storePath: file,
    livenessIntervalMs: 0,
    getOrcaPorts: async () => new Set([6768]),
    getPrimaryTunnelNames: () => new Set(['orca-primary']),
    launch: (target) => {
      const child = makeFakeChild(9100)
      queueMicrotask(() => {
        const entry = remoteTunnels.get(target)
        const port = entry?.ports[0]?.portNumber ?? 8080
        child.stdout.emit('data', `Hosting port ${port} at https://abc12345-${port}.asse.devtunnels.ms/\r\n`)
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${target}\r\n`)
      })
      return child
    },
    run: async (args) => {
      cliCalls.push(args)
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') {
        const key = remoteTunnels.has(args[1]) ? args[1] : `${args[1]}.asse`
        const found = remoteTunnels.get(key)
        if (!found) {
          throw Object.assign(new Error('not found'), { stderr: `Tunnel not found: ${args[1]}` })
        }
        return JSON.stringify({
          tunnel: {
            tunnelId: found.tunnelId,
            ports: found.ports,
            accessControl: found.accessControl,
            hostConnections: 1
          }
        })
      }
      if (args[0] === 'create') {
        const fullId = `${args[1]}.asse`
        remoteTunnels.set(fullId, {
          tunnelId: fullId,
          ports: [],
          accessControl: [],
          portAccessControl: []
        })
        return JSON.stringify({ tunnel: { tunnelId: fullId, ports: [], accessControl: [] } })
      }
      if (args[0] === 'port' && args[1] === 'create') {
        const entry = remoteTunnels.get(args[2])
        const p = Number(args[4])
        entry.ports.push({ portNumber: p, protocol: 'http' })
        return JSON.stringify({ portNumber: p, protocol: 'http' })
      }
      if (args[0] === 'port' && args[1] === 'show') {
        const key = remoteTunnels.has(args[2]) ? args[2] : `${args[2]}.asse`
        const entry = remoteTunnels.get(key)
        const portObj = entry.ports.find((p) => p.portNumber === Number(args[4]))
        return JSON.stringify({
          port: {
            tunnelId: entry.tunnelId,
            portNumber: portObj.portNumber,
            protocol: portObj.protocol,
            accessControl: entry.portAccessControl
          }
        })
      }
      if (args[0] === 'access' && args[1] === 'create') {
        const entry = remoteTunnels.get(args[2])
        entry.accessControl.push({ type: 'Anonymous', scopes: ['connect'] })
        return JSON.stringify({ ok: true })
      }
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    }
  })

  // 1. Reuse existing anonymous tunnel without destroying or recreating it
  const savedReuse = await manager.save({
    label: 'Webhook Bot',
    tunnelId: 'existing-bot.asse',
    port: 8081,
    accessMode: 'anonymous'
  })
  assert.equal(savedReuse.ok, true)
  const startedReuse = await manager.start({ id: savedReuse.tunnel.id })
  assert.equal(startedReuse.ok, true)
  assert.equal(startedReuse.tunnel.statusKind, 'running')
  assert.equal(
    cliCalls.some((a) => a[0] === 'create' || a[0] === 'delete' || a[0] === 'access'),
    false
  )

  // Live edit restriction: core fields blocked while running, label edit allowed
  const blockedEdit = await manager.save({
    id: savedReuse.tunnel.id,
    label: 'Webhook Bot',
    tunnelId: 'existing-bot.asse',
    port: 8082,
    accessMode: 'anonymous'
  })
  assert.match(blockedEdit.error, /运行中不可修改/)
  const okLabelEdit = await manager.save({
    id: savedReuse.tunnel.id,
    label: 'Webhook Bot Renamed',
    tunnelId: 'existing-bot.asse',
    port: 8081,
    accessMode: 'anonymous'
  })
  assert.equal(okLabelEdit.ok, true)

  // 2. Create brand new anonymous tunnel -> runs create + port create + access create (--anonymous --scopes connect) + re-verify
  cliCalls.length = 0
  const savedNewAnon = await manager.save({
    label: 'New Webhook',
    tunnelId: 'fresh-webhook',
    port: 8085,
    accessMode: 'anonymous'
  })
  assert.equal(savedNewAnon.ok, true)
  const startedNewAnon = await manager.start({ id: savedNewAnon.tunnel.id })
  assert.equal(startedNewAnon.ok, true)
  assert.deepEqual(cliCalls, [
    ['user', 'show'],
    ['show', 'fresh-webhook', '--json'],
    ['create', 'fresh-webhook', '--expiration', '30d', '--json'],
    ['port', 'create', 'fresh-webhook.asse', '-p', '8085', '--protocol', 'http', '--json'],
    ['access', 'create', 'fresh-webhook.asse', '--anonymous', '--scopes', 'connect', '--json'],
    ['show', 'fresh-webhook.asse', '--json'],
    ['port', 'show', 'fresh-webhook.asse', '-p', '8085', '--json']
  ])

  // 3. Create brand new private tunnel -> NEVER calls access create
  cliCalls.length = 0
  const savedPriv = await manager.save({
    label: 'Private Service',
    tunnelId: 'fresh-private',
    port: 3001,
    accessMode: 'private'
  })
  const startedPriv = await manager.start({ id: savedPriv.tunnel.id })
  assert.equal(startedPriv.ok, true)
  assert.equal(
    cliCalls.some((a) => a[0] === 'access'),
    false
  )

  // 4. Fail-closed checks: private mode rejects existing anonymous tunnel; anonymous mode rejects host/manage scope or extra ports
  assert.match(
    verifyAnonymousModeAcl({
      tunnelId: 'a.asse',
      accessControl: [{ type: 'Anonymous', scopes: ['connect', 'host'] }]
    }),
    /超出 connect 范围/
  )
  assert.match(
    verifyAnonymousModeAcl({
      tunnelId: 'a.asse',
      accessControl: [{ type: 'Organization', scopes: ['connect'] }]
    }),
    /额外访问授权/
  )

  remoteTunnels.set('extra-port.asse', {
    tunnelId: 'extra-port.asse',
    ports: [
      { portNumber: 8090, protocol: 'http' },
      { portNumber: 9000, protocol: 'http' }
    ],
    accessControl: [{ type: 'Anonymous', scopes: ['connect'] }],
    portAccessControl: []
  })
  const extraCfg = await manager.save({
    label: 'Extra Port',
    tunnelId: 'extra-port.asse',
    port: 8090,
    accessMode: 'anonymous'
  })
  const extraRes = await manager.start({ id: extraCfg.tunnel.id })
  assert.match(extraRes.error, /9000/)

  remoteTunnels.set('priv-mismatch.asse', {
    tunnelId: 'priv-mismatch.asse',
    ports: [{ portNumber: 8091, protocol: 'http' }],
    accessControl: [],
    portAccessControl: [{ type: 'Anonymous', scopes: ['connect'] }]
  })
  const privMismatchCfg = await manager.save({
    label: 'Private Mismatch',
    tunnelId: 'priv-mismatch.asse',
    port: 8091,
    accessMode: 'private'
  })
  const privMismatchRes = await manager.start({ id: privMismatchCfg.tunnel.id })
  assert.match(privMismatchRes.error, /匿名访问/)

  // 5. Remove stops child and deletes local config ONLY (never calls devtunnel delete)
  cliCalls.length = 0
  const removed = await manager.remove({ id: savedReuse.tunnel.id })
  assert.equal(removed.ok, true)
  assert.equal(
    cliCalls.some((a) => a[0] === 'delete'),
    false
  )

  await manager.stopAll()
  assert.equal(manager.summary().running, 0)
})

test('custom tunnel watchdog auto-restarts on Unauthorized token refresh failure, detects login expiry, zombie host, backoff cap, and stopAll cleanup', async (t) => {
  const { file } = makeTempStore(t)
  assert.equal(
    isHostTokenRefreshFailure(
      'devtunnel: Error connecting host tunnel session: Not authorizedUnauthorized. Refreshed tunnel access token is not valid. Tunnel service response status code: Unauthorized'
    ),
    true
  )
  assert.equal(extractHostConnections({ hostConnections: 0 }), 0)
  assert.equal(extractHostConnections({ hostConnectionsCount: 2 }), 2)
  assert.equal(extractHostConnections({ status: { hostConnectionCount: 0 } }), 0)

  let signedIn = true
  let hostConnections = 1
  const launchedChildren = []
  const forceKilledPids = []

  const manager = createCustomManager({
    storePath: file,
    backoffMs: [20, 40],
    maxConsecutiveRestarts: 2,
    livenessIntervalMs: 30,
    zombieGraceMs: 0,
    stableResetMs: 60000,
    getOrcaPorts: async () => new Set([6768]),
    getPrimaryTunnelNames: () => new Set(['orca-primary']),
    killPid: async (pid) => {
      forceKilledPids.push(pid)
    },
    launch: (target) => {
      const idx = launchedChildren.length
      const child = makeFakeChild(9200 + idx)
      launchedChildren.push(child)
      queueMicrotask(() => {
        child.stdout.emit('data', 'Hosting port 8088 at https://rec12345-8088.asse.devtunnels.ms/\r\n')
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${target}\r\n`)
      })
      return child
    },
    run: async (args) => {
      if (args[0] === 'user') {
        return signedIn ? 'Logged in as user@example.com using Microsoft.' : 'Not logged in.'
      }
      if (args[0] === 'show') {
        return JSON.stringify({
          tunnel: {
            tunnelId: 'watchdog-svc.asse',
            ports: [{ portNumber: 8088, protocol: 'http' }],
            accessControl: [],
            hostConnections
          }
        })
      }
      if (args[0] === 'port' && args[1] === 'show') {
        return privatePortShow('watchdog-svc.asse', 8088)
      }
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    }
  })

  const saved = await manager.save({
    label: 'Watchdog Service',
    tunnelId: 'watchdog-svc.asse',
    port: 8088,
    accessMode: 'private',
    autoRestart: true
  })
  const id = saved.tunnel.id
  const startRes = await manager.start({ id })
  assert.equal(startRes.ok, true)
  assert.equal(launchedChildren.length, 1)

  // Case 1: Hung process emits Unauthorized token refresh error while CLI user is STILL signed in -> auto-kills & respawns
  launchedChildren[0].stderr.emit(
    'data',
    'devtunnel: Error connecting host tunnel session: Not authorizedUnauthorized. Refreshed tunnel access token is not valid. Tunnel service response status code: Unauthorized\r\n'
  )
  await new Promise((resolve) => setTimeout(resolve, 120))
  assert.equal(launchedChildren[0].killCalls, 1)
  assert.equal(launchedChildren.length, 2)
  const afterRecovery = manager.status().tunnels[0]
  assert.equal(afterRecovery.statusKind, 'running')
  assert.equal(afterRecovery.restartCount, 1)
  assert.ok(afterRecovery.lastRecoveryAt)
  assert.match(afterRecovery.lastRecoveryReason, /Unauthorized/)

  // Case 2: Periodic liveness check detects 2 consecutive hostConnections === 0 (zombie host) -> triggers restart #2
  hostConnections = 0
  await new Promise((resolve) => setTimeout(resolve, 150))
  assert.equal(launchedChildren.length, 3)
  assert.equal(manager.status().tunnels[0].restartCount, 2)

  // Case 3: Third failure exceeds maxConsecutiveRestarts=2 -> pauses in error state instead of tight-looping
  hostConnections = 1
  launchedChildren[2].stderr.emit(
    'data',
    'Refreshed tunnel access token is not valid.\r\n'
  )
  await new Promise((resolve) => setTimeout(resolve, 80))
  assert.equal(launchedChildren.length, 3)
  assert.equal(manager.status().tunnels[0].statusKind, 'error')
  assert.match(manager.status().tunnels[0].lastError, /连续自动重启 2 次/)

  // Case 4: Manual restart resets retry counter; if CLI login expired -> marks login_required without respawning
  const restarted = await manager.restart({ id })
  assert.equal(restarted.ok, true)
  assert.equal(launchedChildren.length, 4)
  signedIn = false
  launchedChildren[3].stderr.emit(
    'data',
    'Error connecting host tunnel session: Not authorizedUnauthorized. Refreshed tunnel access token is not valid.\r\n'
  )
  await new Promise((resolve) => setTimeout(resolve, 80))
  assert.equal(launchedChildren.length, 4)
  const expiredState = manager.status().tunnels[0]
  assert.equal(expiredState.statusKind, 'login_required')
  assert.equal(expiredState.login, true)

  // Case 5: stopAllSync kills all active processes on worker teardown
  signedIn = true
  await manager.start({ id })
  const liveChild = launchedChildren.at(-1)
  manager.stopAllSync()
  assert.equal(liveChild.killCalls, 1)
  assert.equal(manager.summary().running, 0)
  assert.deepEqual(forceKilledPids, [])
})

test('probeLocalHealth checks loopback HTTP status without following redirects and reports unreachable cleanly', async (t) => {
  const server = http.createServer((req, res) => {
    if (req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'text/plain' })
      res.end('ok')
      return
    }
    if (req.url === '/fail') {
      res.writeHead(503)
      res.end('down')
      return
    }
    if (req.url === '/redirect') {
      res.writeHead(302, { Location: 'http://example.invalid/ssrf' })
      res.end()
      return
    }
    res.writeHead(404)
    res.end()
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address()
  t.after(() => new Promise((resolve) => server.close(resolve)))

  const ok = await probeLocalHealth(`http://127.0.0.1:${port}/health`, port)
  assert.equal(ok.status, 'healthy')
  assert.equal(ok.httpStatus, 200)

  const fail = await probeLocalHealth(`http://127.0.0.1:${port}/fail`, port)
  assert.equal(fail.status, 'unhealthy')
  assert.equal(fail.httpStatus, 503)

  // Must NOT follow 302 redirect to external host
  const redir = await probeLocalHealth(`http://127.0.0.1:${port}/redirect`, port)
  assert.equal(redir.status, 'healthy')
  assert.equal(redir.httpStatus, 302)

  // Close server -> reports unreachable cleanly
  await new Promise((resolve) => server.close(resolve))
  const down = await probeLocalHealth(`http://127.0.0.1:${port}/health`, port, { timeoutMs: 1000 })
  assert.equal(down.status, 'unreachable')
  assert.equal(down.httpStatus, null)
})

test('statusBarSummary summarizes primary and custom tunnel states cleanly', () => {
  assert.equal(
    statusBarSummary({ statusKind: 'stopped' }, { running: 0, reconnecting: 0, error: 0, loginRequired: 0 }).tone,
    'neutral'
  )
  const primaryOnly = statusBarSummary(
    { statusKind: 'running' },
    { running: 0, reconnecting: 0, error: 0, loginRequired: 0 }
  )
  assert.equal(primaryOnly.tone, 'success')
  assert.match(primaryOnly.text, /已开启/)

  const both = statusBarSummary(
    { statusKind: 'running' },
    { running: 2, reconnecting: 0, error: 0, loginRequired: 0 }
  )
  assert.equal(both.tone, 'success')
  assert.match(both.text, /3 运行中/)

  const reconnecting = statusBarSummary(
    { statusKind: 'running' },
    { running: 0, reconnecting: 1, error: 0, loginRequired: 0 }
  )
  assert.equal(reconnecting.tone, 'warning')
  assert.match(reconnecting.text, /重连中/)

  const err = statusBarSummary(
    { statusKind: 'stopped' },
    { running: 0, reconnecting: 0, error: 1, loginRequired: 0 }
  )
  assert.equal(err.tone, 'danger')
  assert.match(err.text, /异常/)
})

test('custom tunnel review fixes: error copy avoids mobile reset button, disabling autoRestart cancels reconnect timer, and stale health probes are discarded', async (t) => {
  const { file } = makeTempStore(t)
  let resolveSlowProbe = null
  const children = []
  const manager = createCustomManager({
    storePath: file,
    backoffMs: [120],
    livenessIntervalMs: 0,
    getOrcaPorts: async () => new Set([6768]),
    getPrimaryTunnelNames: () => new Set(['orca-primary']),
    probeHealth: () =>
      new Promise((resolve) => {
        resolveSlowProbe = () => resolve({ status: 'healthy', httpStatus: 200, checkedAt: Date.now() })
      }),
    launch: (target) => {
      const child = makeFakeChild(9300 + children.length)
      children.push(child)
      queueMicrotask(() => {
        child.stdout.emit('data', 'Hosting port 8095 at https://fix12345-8095.asse.devtunnels.ms/\r\n')
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${target}\r\n`)
      })
      return child
    },
    run: async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show' && args[1].startsWith('anon-err')) {
        return JSON.stringify({
          tunnel: {
            tunnelId: 'anon-err.asse',
            ports: [{ portNumber: 8096, protocol: 'http' }],
            accessControl: [{ type: 'Anonymous', scopes: ['connect'] }]
          }
        })
      }
      if (args[0] === 'show') {
        return JSON.stringify({
          tunnel: {
            tunnelId: 'fix-svc.asse',
            ports: [{ portNumber: 8095, protocol: 'http' }],
            accessControl: [],
            hostConnections: 1
          }
        })
      }
      if (args[0] === 'port' && args[1] === 'show') {
        return privatePortShow('fix-svc.asse', 8095)
      }
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    }
  })

  // 1. Custom tunnel ACL rejection must NOT tell the user to click mobile tab's "重置通道"
  const badCfg = await manager.save({
    label: 'Mismatch',
    tunnelId: 'anon-err.asse',
    port: 8096,
    accessMode: 'private'
  })
  const badStart = await manager.start({ id: badCfg.tunnel.id })
  assert.match(badStart.error, /匿名访问/)
  assert.doesNotMatch(badStart.error, /重置通道/)

  // 2. Stale health probe finishing after stop() must NOT write localHealth back onto a stopped tunnel
  const cfg = await manager.save({
    label: 'Fix Svc',
    tunnelId: 'fix-svc.asse',
    port: 8095,
    accessMode: 'private',
    healthUrl: 'http://127.0.0.1:8095/health',
    autoRestart: true
  })
  const id = cfg.tunnel.id
  await manager.start({ id })
  assert.ok(resolveSlowProbe)
  await manager.stop({ id })
  resolveSlowProbe()
  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.equal(manager.status().tunnels.find((x) => x.id === id).localHealth, null)

  // 3. Disabling autoRestart while reconnecting cancels pending restart timer
  await manager.start({ id })
  const countBefore = children.length
  children.at(-1).stderr.emit('data', 'Refreshed tunnel access token is not valid.\r\n')
  await new Promise((resolve) => setTimeout(resolve, 30))
  assert.equal(manager.status().tunnels.find((x) => x.id === id).statusKind, 'reconnecting')
  await manager.save({
    id,
    label: 'Fix Svc',
    tunnelId: 'fix-svc.asse',
    port: 8095,
    accessMode: 'private',
    healthUrl: 'http://127.0.0.1:8095/health',
    autoRestart: false
  })
  assert.equal(manager.status().tunnels.find((x) => x.id === id).statusKind, 'stopped')
  await new Promise((resolve) => setTimeout(resolve, 160))
  assert.equal(children.length, countBefore)
})

test('primary settings persistence handles defaults, atomic roundtrip, corrupt recovery, setPrimarySettings validation, and collision protection', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'orca-primary-settings-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'primary-settings.json')

  // Path helper matches platform/env conventions
  assert.equal(
    defaultPrimarySettingsPath({ platform: 'win32', env: { LOCALAPPDATA: 'C:\\Users\\demo\\AppData\\Local' }, home: 'C:\\Users\\demo' }),
    join('C:\\Users\\demo\\AppData\\Local', 'orca-devtunnel-plugin', 'primary-settings.json')
  )
  assert.equal(
    defaultPrimarySettingsPath({ platform: 'win32', env: { LOCALAPPDATA: '..\\bad' }, home: 'C:\\Users\\demo' }),
    join('C:\\Users\\demo', '.orca-devtunnel-plugin', 'primary-settings.json')
  )
  assert.equal(
    defaultPrimarySettingsPath({ platform: 'linux', env: {}, home: '/home/demo' }),
    join('/home/demo', '.config', 'orca-devtunnel-plugin', 'primary-settings.json')
  )

  // Missing file -> safe defaults
  assert.deepEqual(loadPrimarySettings(file), { autoStart: false, namedTunnel: null })

  // Atomic save & load round-trip with no leftover .tmp files
  savePrimarySettings(file, { autoStart: true, namedTunnel: 'my-fixed-primary' })
  assert.deepEqual(loadPrimarySettings(file), { autoStart: true, namedTunnel: 'my-fixed-primary' })
  assert.equal(
    readdirSync(dir).some((name) => name.endsWith('.tmp')),
    false
  )

  // Corrupt JSON and invalid field values recover cleanly without throwing
  writeFileSync(file, '{broken json', 'utf8')
  assert.deepEqual(loadPrimarySettings(file), { autoStart: false, namedTunnel: null })
  writeFileSync(file, JSON.stringify({ version: 1, autoStart: 'true', namedTunnel: 'INVALID NAME!' }), 'utf8')
  assert.deepEqual(loadPrimarySettings(file), { autoStart: false, namedTunnel: null })

  // Controller wiring: setPrimarySettings validation, persistence, and status() fields
  const validFile = join(dir, 'ctrl-primary.json')
  const launched = []
  const ctrl = controller(
    async () => result(),
    (_port, tunnelName) => {
      const child = makeFakeChild(9400 + launched.length)
      launched.push({ tunnelName, child })
      queueMicrotask(() => {
        child.stdout.emit('data', 'Hosting port 6768 at https://prim1234-6768.asse.devtunnels.ms/\r\n')
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${tunnelName}.asse\r\n`)
      })
      return child
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') return privateShow(`${args[1]}.asse`, 6768)
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow(`${args[2]}.asse`, 6768)
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    },
    undefined,
    undefined,
    { settingsPath: validFile }
  )

  assert.equal(ctrl.status().autoStart, false)
  assert.equal(ctrl.status().savedNamedTunnel, null)

  // Invalid inputs rejected cleanly
  assert.match(ctrl.setPrimarySettings({ autoStart: 'yes' }).error, /布尔值/)
  assert.match(ctrl.setPrimarySettings({ namedTunnel: 'BAD_NAME' }).error, /通道名称无效/)

  // Valid update persists and reflects in status()
  const saved = ctrl.setPrimarySettings({ autoStart: true, namedTunnel: 'my-workstation' })
  assert.equal(saved.ok, true)
  assert.equal(saved.autoStart, true)
  assert.equal(saved.namedTunnel, 'my-workstation')
  assert.equal(ctrl.status().autoStart, true)
  assert.equal(ctrl.status().savedNamedTunnel, 'my-workstation')
  assert.deepEqual(loadPrimarySettings(validFile), { autoStart: true, namedTunnel: 'my-workstation' })

  // Saved primary tunnel name is blocked from custom tunnel collision BEFORE primary has even started
  const customStore = join(dir, 'custom-tunnels.json')
  const customMgr = createCustomManager({
    storePath: customStore,
    livenessIntervalMs: 0,
    getOrcaPorts: async () => new Set([6768]),
    getPrimaryTunnelNames: () => {
      const st = ctrl.status()
      return new Set([st.defaultTunnelName, st.namedTunnel, st.savedNamedTunnel].filter(Boolean))
    }
  })
  const collision = await customMgr.save({
    label: 'Collision Test',
    tunnelId: 'my-workstation',
    port: 3000,
    accessMode: 'private'
  })
  assert.match(collision.error, /主通道冲突/)

  // Clearing namedTunnel with empty string or null falls back cleanly
  const cleared = ctrl.setPrimarySettings({ namedTunnel: '' })
  assert.equal(cleared.ok, true)
  assert.equal(cleared.namedTunnel, null)
  assert.equal(ctrl.status().savedNamedTunnel, null)

  // startNamed persists custom named tunnel automatically (best-effort)
  const started = await ctrl.startNamed({ name: 'my-custom-primary' })
  assert.equal(started.namedTunnel, 'my-custom-primary')
  assert.equal(ctrl.status().savedNamedTunnel, 'my-custom-primary')
  assert.deepEqual(loadPrimarySettings(validFile), { autoStart: true, namedTunnel: 'my-custom-primary' })
  ctrl.stop()

  // Disk write error on best-effort persist inside startNamed never fails startNamed
  const brokenSettingsPath = dir // directory path -> writeFile/rename fails
  const resilientCtrl = controller(
    async () => result(),
    (_port, tunnelName) => {
      const child = makeFakeChild(9450)
      queueMicrotask(() => {
        child.stdout.emit('data', 'Hosting port 6768 at https://res12345-6768.asse.devtunnels.ms/\r\n')
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${tunnelName}.asse\r\n`)
      })
      return child
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') return privateShow(`${args[1]}.asse`, 6768)
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow(`${args[2]}.asse`, 6768)
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    },
    undefined,
    undefined,
    { settingsPath: brokenSettingsPath }
  )
  const resilientRes = await resilientCtrl.startNamed({ name: 'my-resilient-primary' })
  assert.equal(resilientRes.namedTunnel, 'my-resilient-primary')
  resilientCtrl.stop()
})

test('custom tunnel autoStart defaults false, stays compatible with v0.3.0 JSON, allows live toggle, and startAutoStart isolates failures & cancellation', async (t) => {
  const { file } = makeTempStore(t)

  // Legacy v0.3.0 JSON omitting autoStart loads safely with autoStart: false
  writeFileSync(
    file,
    JSON.stringify({
      version: 1,
      tunnels: [
        {
          id: 'legacy-1',
          label: 'Legacy Svc',
          tunnelId: 'legacy-svc.asse',
          port: 3000,
          accessMode: 'private',
          healthUrl: null,
          autoRestart: true
        }
      ]
    }),
    'utf8'
  )
  const loadedLegacy = loadCustomTunnels(file)
  assert.equal(loadedLegacy.tunnels.length, 1)
  assert.equal(loadedLegacy.tunnels[0].autoStart, false)

  const launchedTargets = []
  const children = []
  let delayBeforeShow = null

  const makeManager = () =>
    createCustomManager({
      storePath: file,
      livenessIntervalMs: 0,
      getOrcaPorts: async () => new Set([6768]),
      getPrimaryTunnelNames: () => new Set(['orca-primary']),
      launch: (target) => {
        launchedTargets.push(target)
        const child = makeFakeChild(9500 + children.length)
        children.push(child)
        const port = target.startsWith('svc-a') ? 3001 : target.startsWith('svc-c') ? 3003 : 3000
        queueMicrotask(() => {
          child.stdout.emit('data', `Hosting port ${port} at https://auto1234-${port}.asse.devtunnels.ms/\r\n`)
          child.stdout.emit('data', `Ready to accept connections for tunnel: ${target}\r\n`)
        })
        return child
      },
      run: async (args) => {
        if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
        if (args[0] === 'show') {
          if (delayBeforeShow) await delayBeforeShow()
          if (args[1] === 'svc-fail.asse') {
            throw Object.assign(new Error('not found'), { stderr: 'Tunnel not found' })
          }
          const port = args[1].startsWith('svc-a') ? 3001 : args[1].startsWith('svc-c') ? 3003 : 3000
          return privateShow(args[1], port)
        }
        if (args[0] === 'port' && args[1] === 'show') {
          const port = args[2].startsWith('svc-a') ? 3001 : args[2].startsWith('svc-c') ? 3003 : 3000
          return privatePortShow(args[2], port)
        }
        throw new Error(`Unexpected CLI: ${args.join(' ')}`)
      }
    })

  const mgr = makeManager()
  assert.equal(mgr.status().tunnels[0].autoStart, false)

  // Save new entries: one autoStart=true (succeeds), one autoStart=true (fails), one autoStart=false
  const a = await mgr.save({
    label: 'Svc A',
    tunnelId: 'svc-a.asse',
    port: 3001,
    accessMode: 'private',
    autoStart: true
  })
  const b = await mgr.save({
    label: 'Svc Fail',
    tunnelId: 'svc-fail.asse',
    port: 3002,
    accessMode: 'private',
    autoStart: true
  })
  const c = await mgr.save({
    label: 'Svc C',
    tunnelId: 'svc-c.asse',
    port: 3003,
    accessMode: 'private',
    autoStart: false
  })
  assert.equal(a.tunnel.autoStart, true)
  assert.equal(b.tunnel.autoStart, true)
  assert.equal(c.tunnel.autoStart, false)

  // Reload from disk verifies persistence of autoStart
  const mgr2 = makeManager()
  assert.equal(mgr2.status().tunnels.find((x) => x.id === a.tunnel.id).autoStart, true)
  assert.equal(mgr2.status().tunnels.find((x) => x.id === c.tunnel.id).autoStart, false)

  // startAutoStart starts only autoStart=true entries and isolates svc-fail failure from svc-a
  const summary = await mgr2.startAutoStart()
  assert.deepEqual(summary, { attempted: 2, started: 1, failed: 1 })
  assert.equal(mgr2.status().tunnels.find((x) => x.id === a.tunnel.id).statusKind, 'running')
  assert.equal(mgr2.status().tunnels.find((x) => x.id === b.tunnel.id).statusKind, 'error')
  assert.equal(mgr2.status().tunnels.find((x) => x.id === c.tunnel.id).statusKind, 'stopped')
  assert.deepEqual(launchedTargets, ['svc-a.asse'])

  // Toggling autoStart on a running tunnel is allowed (not blocked by coreChanged)
  const toggledLive = await mgr2.save({
    id: a.tunnel.id,
    label: 'Svc A',
    tunnelId: 'svc-a.asse',
    port: 3001,
    accessMode: 'private',
    autoStart: false
  })
  assert.equal(toggledLive.ok, true)
  assert.equal(toggledLive.tunnel.autoStart, false)

  // Re-enable autoStart on running svc-a -> calling startAutoStart skips already-running svc-a
  await mgr2.save({
    id: a.tunnel.id,
    label: 'Svc A',
    tunnelId: 'svc-a.asse',
    port: 3001,
    accessMode: 'private',
    autoStart: true
  })
  await mgr2.remove({ id: b.tunnel.id })
  const secondRun = await mgr2.startAutoStart()
  assert.deepEqual(secondRun, { attempted: 0, started: 0, failed: 0 })
  assert.equal(launchedTargets.length, 1)

  // Cancellation before start and mid-flight prevents spawning children
  await mgr2.stopAll()
  const preCancelled = await mgr2.startAutoStart({ isCancelled: () => true })
  assert.deepEqual(preCancelled, { attempted: 0, started: 0, failed: 0 })
  assert.equal(launchedTargets.length, 1)

  let cancelled = false
  let releaseShow = null
  delayBeforeShow = () =>
    new Promise((resolve) => {
      releaseShow = resolve
    })
  const midFlightPromise = mgr2.startAutoStart({ isCancelled: () => cancelled })
  await new Promise((resolve) => setTimeout(resolve, 15))
  cancelled = true
  releaseShow()
  const midFlightRes = await midFlightPromise
  assert.equal(midFlightRes.started, 0)
  assert.equal(launchedTargets.length, 1)
  assert.equal(mgr2.status().tunnels.find((x) => x.id === a.tunnel.id).statusKind, 'stopped')
})

test('runAutoStart and activate/deactivate orchestrate opt-in auto-start non-blockingly, cancel cleanly, and surface signed-out state', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'orca-autostart-runtime-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const primaryFile = join(dir, 'primary-settings.json')
  const customFile = join(dir, 'custom-tunnels.json')

  // 1. Both disabled -> runAutoStart does nothing and never invokes CLI
  let cliCount = 0
  const idlePrimary = controller(
    async () => result(),
    () => {
      throw new Error('must not launch')
    },
    async () => {
      cliCount++
      throw new Error('must not call cli')
    },
    undefined,
    undefined,
    { settingsPath: primaryFile }
  )
  const idleCustom = createCustomManager({
    storePath: customFile,
    livenessIntervalMs: 0,
    run: async () => {
      cliCount++
      throw new Error('must not call cli')
    },
    launch: () => {
      throw new Error('must not launch')
    }
  })
  const idleRes = await runAutoStart({
    primarySettings: { autoStart: false, namedTunnel: null },
    tunnel: idlePrimary,
    customTunnels: idleCustom
  })
  assert.deepEqual(idleRes, { primary: 'skipped', custom: { attempted: 0, started: 0, failed: 0 } })
  assert.equal(cliCount, 0)

  // 2. Non-blocking activate() starts primary (with showQr: false, NEVER token) + enabled custom tunnel & updates statusBar
  savePrimarySettings(primaryFile, { autoStart: true, namedTunnel: 'my-auto-primary' })
  const tokenCalls = []
  const primaryChildren = []
  const customChildren = []
  let gateShow = null

  let rt = null
  const primaryCtrl = controller(
    async () => result(),
    (_port, tunnelName) => {
      const child = makeFakeChild(9600 + primaryChildren.length)
      primaryChildren.push(child)
      queueMicrotask(() => {
        child.stdout.emit('data', 'Hosting port 6768 at https://prim9999-6768.asse.devtunnels.ms/\r\n')
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${tunnelName}.asse\r\n`)
      })
      return child
    },
    async (args) => {
      if (args[0] === 'token') tokenCalls.push(args)
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') {
        if (gateShow) await gateShow()
        return privateShow('my-auto-primary.asse', 6768)
      }
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow('my-auto-primary.asse', 6768)
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    },
    undefined,
    undefined,
    { settingsPath: primaryFile, onChange: () => rt?.syncStatusBar() }
  )

  const customMgr = createCustomManager({
    storePath: customFile,
    livenessIntervalMs: 0,
    getOrcaPorts: async () => new Set([6768]),
    getPrimaryTunnelNames: () => new Set([primaryCtrl.status().defaultTunnelName, 'my-auto-primary']),
    onChange: () => rt?.syncStatusBar(),
    launch: (target) => {
      const child = makeFakeChild(9700 + customChildren.length)
      customChildren.push(child)
      queueMicrotask(() => {
        child.stdout.emit('data', 'Hosting port 3000 at https://cust9999-3000.asse.devtunnels.ms/\r\n')
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${target}\r\n`)
      })
      return child
    },
    run: async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') {
        if (gateShow) await gateShow()
        return privateShow(args[1], 3000)
      }
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow(args[2], 3000)
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    }
  })

  await customMgr.save({
    label: 'Enabled Custom',
    tunnelId: 'auto-svc.asse',
    port: 3000,
    accessMode: 'private',
    autoStart: true
  })
  await customMgr.save({
    label: 'Manual Custom',
    tunnelId: 'manual-svc.asse',
    port: 3001,
    accessMode: 'private',
    autoStart: false
  })

  const statusUpdates = []
  const registeredHandlers = new Set()
  const mockOrca = {
    panels: {
      handle(name) {
        registeredHandlers.add(name)
      }
    },
    host: {
      call(method, payloadArg) {
        if (method === 'statusBar.update') statusUpdates.push(payloadArg)
        return Promise.resolve()
      }
    }
  }

  const gateResolvers = []
  gateShow = () =>
    new Promise((resolve) => {
      gateResolvers.push(resolve)
    })

  rt = createPluginRuntime({
    tunnel: primaryCtrl,
    customTunnels: customMgr,
    syncIntervalMs: 0
  })

  // activate() MUST return synchronously (not a Promise) while startup proceeds in background
  const activateReturn = rt.activate(mockOrca)
  assert.equal(activateReturn, undefined)
  assert.equal(registeredHandlers.has('setPrimarySettings'), true)

  // Wait a tick for microtask auto-start to enter 'starting'
  await new Promise((resolve) => setTimeout(resolve, 25))
  assert.equal(primaryCtrl.status().statusKind, 'starting')
  assert.ok(statusUpdates.some((u) => /启动中/.test(u.text)))

  // Release gate so both primary and enabled custom tunnel reach running
  gateShow = null
  for (const resolve of gateResolvers.splice(0)) resolve()
  await new Promise((resolve) => setTimeout(resolve, 60))

  assert.equal(primaryCtrl.status().statusKind, 'running')
  assert.equal(primaryCtrl.status().namedTunnel, 'my-auto-primary')
  assert.equal(tokenCalls.length, 0, 'auto-start must NEVER mint a connect token or QR')
  assert.equal(customMgr.status().tunnels.find((x) => x.tunnelId === 'auto-svc.asse').statusKind, 'running')
  assert.equal(customMgr.status().tunnels.find((x) => x.tunnelId === 'manual-svc.asse').statusKind, 'stopped')
  assert.match(statusUpdates.at(-1).text, /2 运行中/)

  // 3. deactivate() cancels both queued AND mid-flight auto-start cleanly and stops running tunnels
  await rt.deactivate()
  assert.equal(primaryCtrl.status().statusKind, 'stopped')
  assert.equal(customMgr.summary().running, 0)

  const primaryCountBefore = primaryChildren.length
  const customCountBefore = customChildren.length
  rt.activate(mockOrca)
  await rt.deactivate()
  await new Promise((resolve) => setTimeout(resolve, 30))
  assert.equal(primaryChildren.length, primaryCountBefore, 'deactivate must cancel queued primary auto-start')
  assert.equal(customChildren.length, customCountBefore, 'deactivate must cancel queued custom auto-start')

  // Mid-flight cancellation: deactivate while CLI show is still pending -> zero orphaned children
  gateShow = () =>
    new Promise((resolve) => {
      gateResolvers.push(resolve)
    })
  rt.activate(mockOrca)
  await new Promise((resolve) => setTimeout(resolve, 25))
  assert.equal(primaryCtrl.status().statusKind, 'starting')
  await rt.deactivate()
  gateShow = null
  for (const resolve of gateResolvers.splice(0)) resolve()
  await new Promise((resolve) => setTimeout(resolve, 30))
  assert.equal(primaryChildren.length, primaryCountBefore, 'mid-flight deactivate must not spawn primary host')
  assert.equal(customChildren.length, customCountBefore, 'mid-flight deactivate must not spawn custom host')
  assert.equal(primaryCtrl.status().statusKind, 'stopped')
  assert.equal(customMgr.summary().running, 0)

  // 4. Signed-out state surfaces auth_required / login_required gracefully and updates statusBar
  const signedOutUpdates = []
  let signedOutRt = null
  const signedOutPrimary = controller(
    async () => result(),
    () => {
      throw new Error('must not launch when signed out')
    },
    async (args) => {
      if (args[0] === 'user') return 'Not logged in.'
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    },
    undefined,
    undefined,
    { settingsPath: primaryFile, onChange: () => signedOutRt?.syncStatusBar() }
  )
  const signedOutCustom = createCustomManager({
    storePath: customFile,
    livenessIntervalMs: 0,
    getOrcaPorts: async () => new Set([6768]),
    getPrimaryTunnelNames: () => new Set([signedOutPrimary.status().defaultTunnelName, 'my-auto-primary']),
    onChange: () => signedOutRt?.syncStatusBar(),
    launch: () => {
      throw new Error('must not launch when signed out')
    },
    run: async (args) => {
      if (args[0] === 'user') return 'Not logged in.'
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    }
  })
  signedOutRt = createPluginRuntime({
    tunnel: signedOutPrimary,
    customTunnels: signedOutCustom,
    syncIntervalMs: 0
  })
  signedOutRt.activate({
    panels: { handle() {} },
    host: {
      call(method, payloadArg) {
        if (method === 'statusBar.update') signedOutUpdates.push(payloadArg)
        return Promise.resolve()
      }
    }
  })
  await new Promise((resolve) => setTimeout(resolve, 60))
  assert.equal(signedOutPrimary.status().statusKind, 'auth_required')
  assert.equal(signedOutCustom.status().tunnels.find((x) => x.tunnelId === 'auto-svc.asse').statusKind, 'login_required')
  assert.equal(signedOutUpdates.at(-1).tone, 'warning')
  assert.match(signedOutUpdates.at(-1).text, /需登录/)
  await signedOutRt.deactivate()
})

test('connectNamed heals zombie named host (hostConnections === 0 past grace) before minting fresh QR', async () => {
  const name = 'orca-zombie-refresh'
  const fullId = `${name}.asse`
  const namedHost = 'zomb1234-6768.asse.devtunnels.ms'
  const freshJwt = token({ tunnelId: name, clusterId: 'asse' })
  let hostConnections = 1
  const launched = []
  const cliOrder = []

  const tunnel = controller(
    async () => result(),
    () => {
      const child = makeFakeChild(9800 + launched.length)
      launched.push(child)
      queueMicrotask(() => {
        child.stdout.emit('data', `Hosting port 6768 at https://${namedHost}/\r\n`)
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${fullId}\r\n`)
      })
      return child
    },
    async (args) => {
      cliOrder.push(args[0])
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') return privateShow(fullId, 6768, { hostConnections })
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow(fullId, 6768)
      if (args[0] === 'token') return JSON.stringify({ token: freshJwt })
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    },
    undefined,
    undefined,
    { livenessIntervalMs: 0, zombieGraceMs: 15 }
  )

  const initial = await tunnel.startNamed({ name })
  assert.equal(launched.length, 1)
  assert.equal(tunnel.status().statusKind, 'running')

  // Simulate cloud relay drop past grace window while local process stays alive as zombie
  hostConnections = 0
  await new Promise((resolve) => setTimeout(resolve, 25))
  cliOrder.length = 0

  const refreshed = await tunnel.connectNamed({ name, showQr: true })
  assert.equal(launched[0].killCalls, 1, 'zombie host must be killed before respawn')
  assert.equal(launched.length, 2, 'fresh host must be spawned')
  assert.notEqual(refreshed.sessionId, initial.sessionId, 'QR must bind to the newly healed session')
  assert.ok(refreshed.bits && refreshed.size > 21)
  assert.equal(refreshed.pairingCode, connectPayload(localOffer(result()), namedHost, freshJwt, fullId))
  assert.equal(cliOrder.at(-1), 'token', 'token must only be minted after verification and respawn')
  assert.equal(tunnel.status().statusKind, 'running')
  assert.equal(tunnel.status().securityVerified, true)

  tunnel.stop()
})

test('primary named tunnel periodic liveness detects two consecutive zero hostConnections, ignores transient single zero, and silently restarts without minting QR', async () => {
  const name = 'orca-liveness-box'
  const fullId = `${name}.asse`
  const namedHost = 'live1234-6768.asse.devtunnels.ms'
  const showSequence = [1, 0, 1, 0, 0, 1, 1, 1]
  let showIdx = 0
  const launched = []
  let tokenCalls = 0

  const tunnel = controller(
    async () => result(),
    () => {
      const child = makeFakeChild(9810 + launched.length)
      launched.push(child)
      queueMicrotask(() => {
        child.stdout.emit('data', `Hosting port 6768 at https://${namedHost}/\r\n`)
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${fullId}\r\n`)
      })
      return child
    },
    async (args) => {
      if (args[0] === 'token') {
        tokenCalls++
        return JSON.stringify({ token: token({ tunnelId: name, clusterId: 'asse' }) })
      }
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') {
        const hostConnections =
          showIdx < showSequence.length ? showSequence[showIdx++] : 1
        return privateShow(fullId, 6768, { hostConnections })
      }
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow(fullId, 6768)
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    },
    undefined,
    undefined,
    {
      livenessIntervalMs: 25,
      zombieGraceMs: 0,
      backoffMs: [20, 40],
      stableResetMs: 5000,
      maxConsecutiveRestarts: 3
    }
  )

  await tunnel.startNamed({ name })
  assert.equal(launched.length, 1)

  // Wait past first two liveness ticks (0 then 1 -> transient zero must NOT restart)
  await new Promise((resolve) => setTimeout(resolve, 65))
  assert.equal(launched.length, 1, 'single transient zero hostConnections must not restart')

  // Wait past next two consecutive zeros + 20ms backoff restart
  await new Promise((resolve) => setTimeout(resolve, 140))
  assert.equal(launched[0].killCalls, 1)
  assert.equal(launched.length, 2, 'two consecutive zero checks must silently restart host')
  assert.equal(tokenCalls, 0, 'auto-recovery must NEVER mint a QR or connect token')
  assert.equal(tunnel.status().statusKind, 'running')
  assert.equal(tunnel.status().consecutiveRestarts, 1)
  assert.ok(tunnel.status().lastRecoveryAt)

  tunnel.stop()
})

test('primary named tunnel auto-recovers on live Unauthorized token refresh output without hanging', async () => {
  const name = 'orca-unauth-recover'
  const fullId = `${name}.asse`
  const namedHost = 'unau1234-6768.asse.devtunnels.ms'
  const launched = []
  let tokenCalls = 0

  const tunnel = controller(
    async () => result(),
    () => {
      const child = makeFakeChild(9820 + launched.length)
      launched.push(child)
      queueMicrotask(() => {
        child.stdout.emit('data', `Hosting port 6768 at https://${namedHost}/\r\n`)
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${fullId}\r\n`)
      })
      return child
    },
    async (args) => {
      if (args[0] === 'token') tokenCalls++
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') return privateShow(fullId, 6768, { hostConnections: 1 })
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow(fullId, 6768)
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    },
    undefined,
    undefined,
    {
      livenessIntervalMs: 0,
      backoffMs: [20, 40],
      stableResetMs: 50,
      maxConsecutiveRestarts: 3
    }
  )

  await tunnel.startNamed({ name })
  assert.equal(launched.length, 1)

  launched[0].stderr.emit(
    'data',
    'devtunnel: Error connecting host tunnel session: Not authorizedUnauthorized. Refreshed tunnel access token is not valid. Tunnel service response status code: Unauthorized\r\n'
  )
  await new Promise((resolve) => setTimeout(resolve, 90))
  assert.equal(launched[0].killCalls, 1)
  assert.equal(launched.length, 2)
  assert.equal(tokenCalls, 0)
  assert.equal(tunnel.status().statusKind, 'running')

  // After stableResetMs, consecutiveRestarts resets to 0
  await new Promise((resolve) => setTimeout(resolve, 80))
  assert.equal(tunnel.status().consecutiveRestarts, 0)

  tunnel.stop()
})

test('primary named tunnel stops retrying and enters auth_required when login expires during recovery or liveness', async () => {
  const name = 'orca-auth-expire'
  const fullId = `${name}.asse`
  const namedHost = 'auth1234-6768.asse.devtunnels.ms'
  let signedIn = true
  let livenessAuthErr = false
  const launched = []

  const tunnel = controller(
    async () => result(),
    () => {
      const child = makeFakeChild(9830 + launched.length)
      launched.push(child)
      queueMicrotask(() => {
        child.stdout.emit('data', `Hosting port 6768 at https://${namedHost}/\r\n`)
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${fullId}\r\n`)
      })
      return child
    },
    async (args) => {
      if (args[0] === 'user') {
        return signedIn ? 'Logged in as user@example.com using Microsoft.' : 'Not logged in.'
      }
      if (args[0] === 'show') {
        if (livenessAuthErr) {
          throw Object.assign(new Error('expired'), { stderr: 'AADSTS700082: refresh token expired' })
        }
        return privateShow(fullId, 6768, { hostConnections: 1 })
      }
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow(fullId, 6768)
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    },
    undefined,
    undefined,
    { livenessIntervalMs: 30, zombieGraceMs: 0, backoffMs: [20], maxConsecutiveRestarts: 3 }
  )

  // Case 1: Unauthorized on stderr when user show reports logged out -> auth_required, zero restarts
  await tunnel.startNamed({ name })
  assert.equal(launched.length, 1)
  signedIn = false
  launched[0].stderr.emit('data', 'Refreshed tunnel access token is not valid.\r\n')
  await new Promise((resolve) => setTimeout(resolve, 90))
  assert.equal(launched.length, 1, 'must not respawn when signed out')
  assert.equal(tunnel.status().statusKind, 'auth_required')
  assert.equal(tunnel.status().login, true)

  // Case 2: Liveness devtunnel show hits AADSTS auth expiry -> stops and sets auth_required with zero restarts
  signedIn = true
  await tunnel.startNamed({ name })
  assert.equal(launched.length, 2)
  livenessAuthErr = true
  await new Promise((resolve) => setTimeout(resolve, 90))
  assert.equal(launched[1].killCalls, 1)
  assert.equal(launched.length, 2, 'must not respawn on liveness auth expiry')
  assert.equal(tunnel.status().statusKind, 'auth_required')
  assert.equal(tunnel.status().login, true)

  tunnel.stop()
})

test('primary named tunnel periodic liveness fails closed immediately on ACL/port tampering or external deletion and never auto-restarts', async () => {
  const name = 'orca-tamper-watch'
  const fullId = `${name}.asse`
  const namedHost = 'tamp1234-6768.asse.devtunnels.ms'
  let mode = 'safe'
  const launched = []

  const tunnel = controller(
    async () => result(),
    () => {
      const child = makeFakeChild(9840 + launched.length)
      launched.push(child)
      queueMicrotask(() => {
        child.stdout.emit('data', `Hosting port 6768 at https://${namedHost}/\r\n`)
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${fullId}\r\n`)
      })
      return child
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') {
        if (mode === 'anon') {
          return privateShow(fullId, 6768, {
            accessControl: [{ type: 'Anonymous', scopes: ['connect'] }],
            hostConnections: 1
          })
        }
        if (mode === 'extra_port') {
          return JSON.stringify({
            tunnel: {
              tunnelId: fullId,
              accessControl: [],
              hostConnections: 1,
              ports: [
                { portNumber: 6768, protocol: 'http' },
                { portNumber: 9222, protocol: 'http' }
              ]
            }
          })
        }
        if (mode === 'deleted') {
          throw Object.assign(new Error('not found'), { stderr: 'Tunnel not found' })
        }
        return privateShow(fullId, 6768, { hostConnections: 1 })
      }
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow(fullId, 6768)
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    },
    undefined,
    undefined,
    { livenessIntervalMs: 25, zombieGraceMs: 0, backoffMs: [15], maxConsecutiveRestarts: 3 }
  )

  // 1. Anonymous ACL added externally -> immediate fail-closed stop, zero auto-restarts
  await tunnel.startNamed({ name })
  mode = 'anon'
  await new Promise((resolve) => setTimeout(resolve, 90))
  assert.equal(launched[0].killCalls, 1)
  assert.equal(launched.length, 1)
  assert.equal(tunnel.status().statusKind, 'error')
  assert.equal(tunnel.status().active, false)
  assert.match(tunnel.status().state, /匿名访问/)

  // 2. Extra port added externally -> immediate fail-closed stop, zero auto-restarts
  mode = 'safe'
  await tunnel.startNamed({ name })
  mode = 'extra_port'
  await new Promise((resolve) => setTimeout(resolve, 90))
  assert.equal(launched[1].killCalls, 1)
  assert.equal(launched.length, 2)
  assert.equal(tunnel.status().statusKind, 'error')
  assert.match(tunnel.status().state, /9222/)

  // 3. Tunnel deleted externally (404) -> stop and surface error without silently recreating
  mode = 'safe'
  await tunnel.startNamed({ name })
  mode = 'deleted'
  await new Promise((resolve) => setTimeout(resolve, 90))
  assert.equal(launched[2].killCalls, 1)
  assert.equal(launched.length, 3)
  assert.equal(tunnel.status().statusKind, 'error')
  assert.match(tunnel.status().state, /已被外部删除/)

  tunnel.stop()
})

test('primary named tunnel unexpected exit retries with backoff cap, supports stop/deactivate cancel, and manual startNamed bypasses backoff immediately', async () => {
  const name = 'orca-exit-backoff'
  const fullId = `${name}.asse`
  const namedHost = 'back1234-6768.asse.devtunnels.ms'
  const launched = []
  let failOnSpawn = false

  const tunnel = controller(
    async () => result(),
    () => {
      const child = makeFakeChild(9850 + launched.length)
      launched.push(child)
      queueMicrotask(() => {
        if (failOnSpawn) {
          child.stderr.emit('data', 'transient network failure\r\n')
          child.emit('close', 1, null)
          return
        }
        child.stdout.emit('data', `Hosting port 6768 at https://${namedHost}/\r\n`)
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${fullId}\r\n`)
      })
      return child
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') return privateShow(fullId, 6768, { hostConnections: 1 })
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow(fullId, 6768)
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    },
    undefined,
    undefined,
    { livenessIntervalMs: 0, backoffMs: [25, 40], maxConsecutiveRestarts: 2 }
  )

  // 1. Unexpected exit enters reconnecting, retries with backoff, and caps at maxConsecutiveRestarts=2
  await tunnel.startNamed({ name })
  assert.equal(launched.length, 1)
  failOnSpawn = true
  launched[0].emit('close', 1, null)
  await new Promise((resolve) => setTimeout(resolve, 10))
  assert.equal(tunnel.status().statusKind, 'reconnecting')
  assert.equal(tunnel.status().namedTunnel, name)
  assert.equal(tunnel.status().busy, false)

  // Wait for both retry attempts to exhaust cap
  await new Promise((resolve) => setTimeout(resolve, 160))
  assert.equal(launched.length, 3, 'initial + 2 auto-restarts then stop at cap')
  assert.equal(tunnel.status().statusKind, 'error')
  assert.match(tunnel.status().state, /连续自动重连 2 次/)

  // 2. Manual stop() during pending reconnect timer cancels timer with zero late spawns
  failOnSpawn = false
  const slowBackoffTunnel = controller(
    async () => result(),
    () => {
      const child = makeFakeChild(9860 + launched.length)
      launched.push(child)
      queueMicrotask(() => {
        child.stdout.emit('data', `Hosting port 6768 at https://${namedHost}/\r\n`)
        child.stdout.emit('data', `Ready to accept connections for tunnel: ${fullId}\r\n`)
      })
      return child
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') return privateShow(fullId, 6768, { hostConnections: 1 })
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow(fullId, 6768)
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    },
    undefined,
    undefined,
    { livenessIntervalMs: 0, backoffMs: [150], maxConsecutiveRestarts: 3 }
  )

  await slowBackoffTunnel.startNamed({ name })
  const countBeforeStop = launched.length
  launched.at(-1).emit('close', 1, null)
  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.equal(slowBackoffTunnel.status().statusKind, 'reconnecting')
  slowBackoffTunnel.stop()
  assert.equal(slowBackoffTunnel.status().statusKind, 'stopped')
  await new Promise((resolve) => setTimeout(resolve, 200))
  assert.equal(launched.length, countBeforeStop, 'stop() must cancel pending reconnect timer')

  // 3. Manual startNamed during reconnecting backoff cancels backoff and starts immediately
  await slowBackoffTunnel.startNamed({ name })
  const countBeforeManual = launched.length
  launched.at(-1).emit('close', 1, null)
  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.equal(slowBackoffTunnel.status().statusKind, 'reconnecting')
  const manualRes = await slowBackoffTunnel.startNamed({ name })
  assert.equal(manualRes.namedTunnel, name)
  assert.equal(slowBackoffTunnel.status().statusKind, 'running')
  assert.equal(slowBackoffTunnel.status().consecutiveRestarts, 0)
  assert.equal(launched.length, countBeforeManual + 1)
  await new Promise((resolve) => setTimeout(resolve, 180))
  assert.equal(launched.length, countBeforeManual + 1, 'old backoff timer must not spawn duplicate host')

  // 4. deactivate() via plugin runtime cancels pending reconnect timer cleanly
  const rt = createPluginRuntime({
    tunnel: slowBackoffTunnel,
    customTunnels: createCustomManager({
      storePath: join(tmpdir(), `orca-noop-${Date.now()}.json`),
      livenessIntervalMs: 0
    }),
    syncIntervalMs: 0
  })
  rt.activate({ panels: { handle() {} }, host: { call: async () => {} } })
  const countBeforeDeactivate = launched.length
  launched.at(-1).emit('close', 1, null)
  await new Promise((resolve) => setTimeout(resolve, 20))
  assert.equal(slowBackoffTunnel.status().statusKind, 'reconnecting')
  await rt.deactivate()
  assert.equal(slowBackoffTunnel.status().statusKind, 'stopped')
  await new Promise((resolve) => setTimeout(resolve, 200))
  assert.equal(launched.length, countBeforeDeactivate, 'deactivate() must cancel pending reconnect timer')
})

test('ephemeral tunnel unexpected exit does NOT auto-restart', async () => {
  const launched = []
  const tunnel = controller(
    async () => result(),
    () => {
      const child = makeFakeChild(9880 + launched.length)
      launched.push(child)
      queueMicrotask(() => {
        child.stdout.emit('data', `Hosting port 6768 at https://${host}/\r\n`)
        child.stdout.emit('data', 'Ready to accept connections for tunnel: sample.use\r\n')
      })
      return child
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as user@example.com using Microsoft.'
      if (args[0] === 'show') return privateShow('sample.use', 6768, { hostConnections: 1 })
      if (args[0] === 'port' && args[1] === 'show') return privatePortShow('sample.use', 6768)
      if (args[0] === 'token') return JSON.stringify({ token: token() })
      throw new Error(`Unexpected CLI: ${args.join(' ')}`)
    },
    undefined,
    undefined,
    { livenessIntervalMs: 25, zombieGraceMs: 0, backoffMs: [15], maxConsecutiveRestarts: 3 }
  )

  const conn = await tunnel.connect()
  assert.ok(conn.bits)
  assert.equal(launched.length, 1)
  launched[0].emit('close', 1, null)
  await new Promise((resolve) => setTimeout(resolve, 90))
  assert.equal(launched.length, 1, 'ephemeral tunnel must never auto-restart')
  assert.equal(tunnel.status().statusKind, 'error')
  assert.equal(tunnel.status().active, false)
})

test('statusBarSummary reports warning Dev Tunnel · 重连中 when primary statusKind is reconnecting', () => {
  const primaryOnly = statusBarSummary(
    { statusKind: 'reconnecting' },
    { running: 0, reconnecting: 0, error: 0, loginRequired: 0 }
  )
  assert.equal(primaryOnly.tone, 'warning')
  assert.equal(primaryOnly.text, 'Dev Tunnel · 重连中')
  assert.match(primaryOnly.tooltip, /手机远程连接/)

  const bothReconnecting = statusBarSummary(
    { statusKind: 'reconnecting' },
    { running: 0, reconnecting: 1, error: 0, loginRequired: 0 }
  )
  assert.equal(bothReconnecting.tone, 'warning')
  assert.equal(bothReconnecting.text, 'Dev Tunnel · 重连中')
  assert.match(bothReconnecting.tooltip, /手机远程连接与附加通道/)
})




