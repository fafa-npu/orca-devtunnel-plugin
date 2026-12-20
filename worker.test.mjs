import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import {
  connectPayload,
  connectTokenClaims,
  controller,
  defaultTunnelName,
  executable,
  extractToken,
  localOffer,
  parseCliJson,
  parseSignedInAccount,
  payload,
  redactSensitive,
  tunnelHost,
  tunnelTarget,
  validateTunnelName,
  verifySinglePort,
  verifyStrictPortShow,
  verifyStrictPrivateAcl
} from './worker.mjs'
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
      if (args[0] === 'user') return 'Logged in as huazha@microsoft.com using Microsoft.'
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
      if (args[0] === 'user') return 'Logged in as huazha@microsoft.com using Microsoft.'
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
      if (args[0] === 'user') return 'Logged in as huazha@microsoft.com using Microsoft.'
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
  assert.equal(namedTamper.status().signedInAccount, 'huazha@microsoft.com')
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
  assert.deepEqual(parseSignedInAccount('Logged in as huazha@microsoft.com using Microsoft.'), {
    signedIn: true,
    account: 'huazha@microsoft.com',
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
      if (args[0] === 'user') return 'Logged in as huazha@microsoft.com using Microsoft.'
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
      if (args[0] === 'user') return 'Logged in as huazha@microsoft.com using Microsoft.'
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
          portUri: 'https://1p925j18-6768.asse.devtunnels.ms/',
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
        if (args[0] === 'user') return 'Logged in as huazha@microsoft.com using Microsoft.'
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
      if (args[0] === 'user') return 'Logged in as huazha@microsoft.com using Microsoft.'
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
        runningChild.stdout.emit('data', 'https://1p925j18-6768.asse.devtunnels.ms/\r\n')
        runningChild.stdout.emit(
          'data',
          'Ready to accept connections for tunnel: orca-real-shape.asse\r\n'
        )
      })
      return runningChild
    },
    async (args) => {
      if (args[0] === 'user') return 'Logged in as huazha@microsoft.com using Microsoft.'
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


