import test from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import {
  connectPayload,
  controller,
  extractToken,
  localOffer,
  payload,
  tunnelHost,
  tunnelTarget
} from './worker.mjs'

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
  for (let n = 0; n < 2; n++) {
    const code = await tunnel.connect()
    assert.equal(code.bits.length, code.size ** 2)
    assert.deepEqual(Object.keys(code).sort(), ['bits', 'sessionId', 'size'])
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

function simulated(run = async ([command]) => (command === 'user' ? 'signed in' : token())) {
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
  assert.match(status.state, /取得地址前.*退出码 0.*未登录/)
  assert.equal(status.login, true)
  assert.doesNotMatch(JSON.stringify(status), /example\.invalid|fake\.|devtunnels\.ms|abababab/)
  assert.deepEqual(tunnel.stop(), status)
})

test('host exit beats a late token error and does not restart on duplicate requests', async () => {
  const pending = Promise.withResolvers()
  const requested = Promise.withResolvers()
  const { child, tunnel } = simulated(async ([command]) => {
    if (command === 'user') {
      return 'signed in'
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
  assert.match(tunnel.status().state, /出码后.*退出码 0.*原因未知/)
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
  await tunnel.start()
  tunnel.stop()
  assert.equal(tunnel.status().state, '已停止')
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
    async ([command]) => (command === 'user' ? 'signed in' : token())
  )
  await tunnel.start()
  child.stdout.emit('data', `https://${host}\nReady to accept connections for tunnel: sample.use\n`)
  const { error } = await tunnel.connect()
  assert.match(error, /复核端口时.*退出码 23/)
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
    assert.match(tunnel.status().state, /取得地址前.*退出码 1.*未收到有效输出.*原因未知/)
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
    'devtunnel host 在取得地址前退出（退出码 1）。有输出，但未识别错误类型，原因未知。'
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
    async ([command]) => (command === 'user' ? 'signed in' : token())
  )
  const first = await tunnel.connect()
  assert.equal(
    first.error,
    'devtunnel host 在取得地址前退出（退出码 1）。CLI 报告 HTTP 429。请向管理员反馈状态码。'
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
    ['The remote certificate is invalid', /证书验证错误/],
    ['The request timed out', /CLI 报告超时/],
    ['连接超时', /CLI 报告超时/]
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
    [String.raw`C:\reports\ETIMEDOUT\data.txt certificate validation failed`, /证书验证错误/],
    ['HTTP 500 ms; HTTP 429', /HTTP 429/],
    ['HTTP 500 ms; request timed out', /CLI 报告超时/]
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
      'devtunnel host 在取得地址前退出（退出码 1）。CLI 报告 HTTP 502。请向管理员反馈状态码。'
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
    [`HTTP 500 ms/request; ${path} request timed out`, /CLI 报告超时/],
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
