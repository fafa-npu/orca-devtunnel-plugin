import test from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { connectPayload, controller, localOffer, payload, tunnelHost } from './worker.mjs'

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
      queueMicrotask(() => child.stdout.emit('data', `Hosting port 6768 at https://${host}/\r\n`))
      return child
    },
    async (args) => {
      if (args[0] === 'user') {
        return loggedIn ? 'signed in' : 'not logged in'
      }
      assert.deepEqual(args, ['token', 'sample.use', '--scopes', 'connect'])
      if (refused) {
        throw new Error('private CLI output')
      }
      return token()
    }
  )
  assert.equal((await tunnel.connect()).login, true)
  assert.equal(starts, 0)
  loggedIn = true
  for (let n = 0; n < 2; n++) {
    const code = await tunnel.connect()
    assert.equal(code.bits.length, code.size ** 2)
    assert.deepEqual(Object.keys(code).sort(), ['bits', 'host', 'size'])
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
  assert.equal(tunnel.status().host, host)
  for (const config of [null, { clientId, tenantId }]) {
    const { bits, size } = await tunnel.code(config)
    assert.ok(size > 21)
    assert.equal(bits.length, size * size)
    assert.match(bits, /^[01]+$/)
  }
  assert.equal(tunnel.stop().active, false)
  assert.ok((await tunnel.code(null)).error)
})
