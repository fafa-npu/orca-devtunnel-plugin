import test from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import {
  connectPayload,
  connectTokenClaims,
  controller,
  defaultTunnelName,
  extractToken,
  localOffer,
  parseCliJson,
  payload,
  tunnelHost,
  tunnelTarget,
  validateTunnelName
} from './worker.mjs'
import qr from './qr.mjs'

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
    async ([command]) => (command === 'user' ? 'signed in' : token())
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
    async ([command]) => (command === 'user' ? 'signed in' : token())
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
        throw Object.assign(new Error('Command failed'), {
          stderr: `Tunnel not found: ${name}\r\n`
        })
      }
      if (args[0] === 'create') {
        return JSON.stringify({ tunnel: { tunnelId: fullId, ports: [], accessControl: [] } })
      }
      if (args[0] === 'port') {
        return JSON.stringify({ portNumber: 6768, protocol: 'http' })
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
    ['token', fullId, '--scopes', 'connect', '--json'],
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
        return `${banner}${JSON.stringify({
          tunnel: { tunnelId: fullId, ports: [], accessControl: [] }
        })}`
      }
      if (args[0] === 'port') {
        return `${banner}${JSON.stringify({ portNumber: 6768, protocol: 'http' })}`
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

  // Path 2: banner before show + token JSON (reuses existing tunnel without create/port create)
  showReturnsFound = true
  cliCalls.length = 0
  const reused = await tunnel.connectNamed(name)
  assert.ok(reused.bits)
  assert.equal(reused.tunnelId, fullId)
  assert.equal(reused.tokenExpiresAt, 4102444800 * 1000)
  assert.deepEqual(cliCalls, [
    ['user', 'show'],
    ['show', name, '--json'],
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
