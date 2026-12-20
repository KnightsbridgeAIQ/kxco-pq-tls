/**
 * The AES-256-GCM usage limit per session key, and the wiping of secrets.
 * Streams run over real net.Socket pairs; WebSockets over an in-memory pair
 * that delivers each message and close on a later turn, as a socket would.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import net from 'node:net'
import { EventEmitter } from 'node:events'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { wrapStream } from '../src/stream.js'
import { wrapWebSocket } from '../src/websocket.js'
import {
  recordUsage, keyUsageLimitOf, wipe, deriveKeys, kemEncapsulate, kemDecapsulate,
  generateKemKeypair, ML_KEM_768, ML_KEM_1024, DEFAULT_KEY_USAGE_LIMIT, MIN_KEY_USAGE_LIMIT,
} from '../src/primitives.js'
import { KxcoPqTlsError, ERR_KEY_USAGE_LIMIT } from '../src/errors.js'
import * as pkg from '../src/index.js'

const isZero = (a) => a instanceof Uint8Array && a.length > 0 && a.every((b) => b === 0)
const nonZero = (a) => a instanceof Uint8Array && a.some((b) => b !== 0)
const event = (emitter, name) => new Promise((res) => emitter.once(name, (...args) => res(args)))

async function within(ms, what, promise) {
  let timer
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`stalled: ${what}`)), ms)
  })
  try {
    return await Promise.race([promise, late])
  } finally {
    clearTimeout(timer)
  }
}

function socketPair() {
  return new Promise((resolve, reject) => {
    let clientSock
    const server = net.createServer((serverSock) => {
      server.close()
      resolve([clientSock, serverSock])
    })
    server.listen(0, '127.0.0.1', () => {
      clientSock = net.connect(server.address().port, '127.0.0.1')
      clientSock.once('error', reject)
    })
    server.once('error', reject)
  })
}

function readAll(stream) {
  return new Promise((resolve, reject) => {
    const chunks = []
    stream.on('data',  (c) => chunks.push(c))
    stream.on('end',   ()  => resolve(Buffer.concat(chunks)))
    stream.on('error', reject)
  })
}

// Three 10-byte records cost exactly 96: 16 * (ceil(10 / 16) + 1) = 32 each.
const RECORD = '0123456789'
const LIMIT_3 = 3 * recordUsage(RECORD.length)

// ---------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------

test('recordUsage: AES blocks plus one for the tag, in bytes', () => {
  assert.equal(recordUsage(0), 16)
  assert.equal(recordUsage(1), 32)
  assert.equal(recordUsage(16), 32)
  assert.equal(recordUsage(17), 48)
  assert.equal(recordUsage(16384), 16 * 1025)
  assert.equal(LIMIT_3, 96)
})

test('keyUsageLimitOf: default 2^38, bounds checked', () => {
  assert.equal(DEFAULT_KEY_USAGE_LIMIT, 2 ** 38)
  assert.equal(keyUsageLimitOf({}), 2 ** 38)
  assert.equal(keyUsageLimitOf(), 2 ** 38)
  assert.equal(keyUsageLimitOf({ keyUsageLimit: MIN_KEY_USAGE_LIMIT }), 32)
  assert.equal(keyUsageLimitOf({ keyUsageLimit: 2 ** 38 }), 2 ** 38)
  for (const bad of [31, 0, -1, 2 ** 38 + 1, 1.5, '96', NaN, Infinity, null, 2n ** 20n]) {
    assert.throws(() => keyUsageLimitOf({ keyUsageLimit: bad }), KxcoPqTlsError, String(bad))
  }
})

test('the default stays under the RFC 8446 section 5.5 figure for AES-GCM', () => {
  // 2^24.5 full-size records of 2^14 bytes, 2^10 + 1 blocks each.
  const rfcBlocks = 2 ** 24.5 * (2 ** 10 + 1)
  assert.ok(DEFAULT_KEY_USAGE_LIMIT / 16 < rfcBlocks)
})

test('wipe zeroes Uint8Arrays and skips anything else', () => {
  const a = new Uint8Array([1, 2, 3])
  const b = Buffer.from([4, 5])
  wipe(a, undefined, null, 'x', b)
  assert.ok(isZero(a))
  assert.ok(isZero(b))
})

test('deriveKeys: same keys as before wiping was added, inputs untouched', () => {
  const ssKem = new Uint8Array(32).fill(0x11)
  const ssDh  = new Uint8Array(32).fill(0x22)
  const salt  = new Uint8Array(64).fill(0x33)
  for (const set of [ML_KEM_768, ML_KEM_1024]) {
    const ikm = new Uint8Array(64)
    ikm.set(ssKem)
    ikm.set(ssDh, 32)
    const base = hkdf(sha256, ikm, salt, set.label, 32)
    const enc = (s) => new TextEncoder().encode(s)
    const { keyC2S, keyS2C } = deriveKeys(ssKem, ssDh, salt, set)
    assert.deepEqual(keyC2S, hkdf(sha256, base, new Uint8Array(0), enc('kxco-pq-tls-v1-c2s'), 32))
    assert.deepEqual(keyS2C, hkdf(sha256, base, new Uint8Array(0), enc('kxco-pq-tls-v1-s2c'), 32))
  }
  assert.ok(ssKem.every((b) => b === 0x11))
  assert.ok(ssDh.every((b) => b === 0x22))
})

test('kemDecapsulate: still agrees with kemEncapsulate, caller key untouched', () => {
  for (const set of [ML_KEM_768, ML_KEM_1024]) {
    const kp = generateKemKeypair(set)
    const before = Uint8Array.from(kp.secretKey)
    const { ciphertext, sharedSecret } = kemEncapsulate(kp.publicKey, set)
    assert.ok(nonZero(sharedSecret))
    assert.deepEqual(kemDecapsulate(ciphertext, kp.secretKey, set), sharedSecret)
    assert.deepEqual(kp.secretKey, before)
  }
})

test('the package exports ERR_KEY_USAGE_LIMIT', () => {
  assert.equal(pkg.ERR_KEY_USAGE_LIMIT, 'ERR_KXCO_PQ_TLS_KEY_USAGE_LIMIT')
  assert.equal(ERR_KEY_USAGE_LIMIT, pkg.ERR_KEY_USAGE_LIMIT)
})

// ---------------------------------------------------------------------------
// Streams
// ---------------------------------------------------------------------------

test('wrapStream: an invalid keyUsageLimit is refused before anything is sent', async () => {
  const [c, s] = await socketPair()
  for (const bad of [31, 2 ** 38 + 1, 1.5, '96']) {
    await assert.rejects(wrapStream(c, { role: 'initiator', keyUsageLimit: bad }), KxcoPqTlsError)
  }
  assert.equal(c.bytesWritten, 0)
  c.destroy()
  s.destroy()
})

test('wrapStream: sending stops at the limit, exactly', async () => {
  const [c, s] = await socketPair()
  const [client, server] = await Promise.all([
    wrapStream(c, { role: 'initiator', keyUsageLimit: LIMIT_3 }),
    wrapStream(s, { role: 'responder' }),
  ])
  const received = readAll(server)
  const failed = event(client, 'error')

  // Three records cost exactly the limit and all go; the fourth does not.
  client.write(RECORD)
  client.write(RECORD)
  client.write(RECORD)
  client.write(RECORD)

  const [err] = await within(5000, 'sender error', failed)
  assert.ok(err instanceof KxcoPqTlsError)
  assert.equal(err.code, ERR_KEY_USAGE_LIMIT)
  assert.match(err.message, /^send:/)
  // The socket closed under it, so the peer's stream ends with what was sent.
  assert.equal((await within(5000, 'peer end', received)).toString(), RECORD.repeat(3))
  // And the sender's keys are gone.
  assert.ok(isZero(client._txKey))
  assert.ok(isZero(client._rxKey))
  assert.ok(c.destroyed)
})

test('wrapStream: a peer that sends past this side\'s limit is cut off', async () => {
  const [c, s] = await socketPair()
  const [client, server] = await Promise.all([
    wrapStream(c, { role: 'initiator' }),
    wrapStream(s, { role: 'responder', keyUsageLimit: LIMIT_3 }),
  ])
  client.on('error', () => {})   // the reset may surface as an error here
  const chunks = []
  server.on('data', (d) => chunks.push(d))
  const failed = event(server, 'error')

  for (let i = 0; i < 4; i++) client.write(RECORD)

  const [err] = await within(5000, 'receiver error', failed)
  assert.equal(err.code, ERR_KEY_USAGE_LIMIT)
  assert.match(err.message, /^receive:/)
  assert.equal(Buffer.concat(chunks).toString(), RECORD.repeat(3))
  assert.ok(isZero(server._rxKey))
  assert.ok(s.destroyed)
})

test('wrapStream: the keys are wiped when both sides finish', async () => {
  const [c, s] = await socketPair()
  const [client, server] = await Promise.all([
    wrapStream(c, { role: 'initiator' }),
    wrapStream(s, { role: 'responder' }),
  ])
  assert.ok(nonZero(client._txKey) && nonZero(server._rxKey))
  const clientRead = readAll(client)
  const serverRead = readAll(server)
  const closed = Promise.all([event(client, 'close'), event(server, 'close')])
  client.end('from client')
  server.end('from server')
  assert.equal((await within(5000, 'server read', serverRead)).toString(), 'from client')
  assert.equal((await within(5000, 'client read', clientRead)).toString(), 'from server')
  await within(5000, `close: client destroyed=${client.destroyed} server destroyed=${server.destroyed}`, closed)
  for (const k of [client._txKey, client._rxKey, server._txKey, server._rxKey]) assert.ok(isZero(k))
})

test('wrapStream: a large transfer under the default limit still works', async () => {
  const [c, s] = await socketPair()
  const [client, server] = await Promise.all([
    wrapStream(c, { role: 'initiator' }),
    wrapStream(s, { role: 'responder' }),
  ])
  const payload = Buffer.alloc(4 * 1024 * 1024, 0xab)
  const received = readAll(server)
  for (let i = 0; i < payload.length; i += 65536) client.write(payload.subarray(i, i + 65536))
  client.end()
  const got = await within(10000, 'large transfer', received)
  assert.ok(got.equals(payload))
  server.end()
})

// ---------------------------------------------------------------------------
// WebSockets, over an in-memory pair
// ---------------------------------------------------------------------------

class MemoryWebSocket extends EventEmitter {
  constructor() {
    super()
    this.readyState = 1
    this.peer = null
    this._closeEmitted = false
  }
  send(data, cb) {
    if (this.readyState !== 1) { if (cb) cb(new Error('not open')); return undefined }
    const copy = Buffer.from(data)
    setImmediate(() => { if (!this.peer._closeEmitted) this.peer.emit('message', copy) })
    if (cb) cb()
    return undefined
  }
  close() {
    if (this.readyState !== 1) return
    this.readyState = 2
    setImmediate(() => {
      this._finish()
      this.peer.readyState = 2
      this.peer._finish()
    })
  }
  _finish() {
    if (this._closeEmitted) return
    this.readyState = 3
    this._closeEmitted = true
    this.emit('close', 1000, Buffer.alloc(0))
  }
}

function memoryPair() {
  const a = new MemoryWebSocket()
  const b = new MemoryWebSocket()
  a.peer = b
  b.peer = a
  return [a, b]
}

async function wsChannels(clientOptions = {}, serverOptions = {}) {
  const [a, b] = memoryPair()
  const [client, server] = await Promise.all([
    wrapWebSocket(a, { role: 'initiator', ...clientOptions }),
    wrapWebSocket(b, { role: 'responder', ...serverOptions }),
  ])
  return { a, b, client, server }
}

test('wrapWebSocket: an invalid keyUsageLimit is refused before anything is sent', async () => {
  const [a] = memoryPair()
  let sent = 0
  a.send = () => { sent++ }
  await assert.rejects(wrapWebSocket(a, { role: 'initiator', keyUsageLimit: 10 }), KxcoPqTlsError)
  assert.equal(sent, 0)
})

test('wrapWebSocket: sending stops at the limit, exactly', async () => {
  const { a, client, server } = await wsChannels({ keyUsageLimit: LIMIT_3 })
  const got = []
  server.on('message', (m) => got.push(m.toString()))
  const peerClosed = event(server, 'close')

  client.send(RECORD)
  client.send(RECORD)
  client.send(RECORD)
  assert.throws(() => client.send(RECORD), (err) =>
    err instanceof KxcoPqTlsError && err.code === ERR_KEY_USAGE_LIMIT && /^send:/.test(err.message))

  await within(5000, 'peer close', peerClosed)
  assert.deepEqual(got, [RECORD, RECORD, RECORD])
  assert.equal(client._txKey, null)
  assert.equal(client._rxKey, null)
  assert.equal(a.readyState, 3)
  // Nothing is sent once the channel is shut.
  assert.throws(() => client.send('more'), /closed/)
})

test('wrapWebSocket: a peer that sends past this side\'s limit is cut off', async () => {
  const { client, server } = await wsChannels({}, { keyUsageLimit: LIMIT_3 })
  const got = []
  server.on('message', (m) => got.push(m.toString()))
  const failed = event(server, 'error')
  const clientClosed = event(client, 'close')

  for (let i = 0; i < 4; i++) client.send(RECORD)

  const [err] = await within(5000, 'receiver error', failed)
  assert.equal(err.code, ERR_KEY_USAGE_LIMIT)
  assert.match(err.message, /^receive:/)
  await within(5000, 'client close', clientClosed)
  assert.deepEqual(got, [RECORD, RECORD, RECORD])
  assert.equal(server._rxKey, null)
})

test('wrapWebSocket: close() wipes the sending key at once, the receiving key on close', async () => {
  const { client, server } = await wsChannels()
  const txKey = client._txKey
  const rxKey = client._rxKey
  const got = []
  client.on('message', (m) => got.push(m.toString()))
  const closed = event(client, 'close')

  // Sent by the peer before it sees the close: still delivered.
  server.send('in flight')
  client.close()
  assert.ok(isZero(txKey))
  assert.equal(client._txKey, null)
  assert.ok(nonZero(client._rxKey))
  assert.throws(() => client.send('after close'), (err) =>
    err instanceof KxcoPqTlsError && /closed/.test(err.message))

  await within(5000, 'close', closed)
  assert.deepEqual(got, ['in flight'])
  assert.ok(isZero(rxKey))
  assert.equal(client._rxKey, null)
  assert.equal(server._txKey, null)
  assert.equal(server._rxKey, null)
})

test('wrapWebSocket: round trip and both directions under the default limit', async () => {
  const { client, server } = await wsChannels()
  const toServer = event(server, 'message')
  client.send('ping')
  assert.equal((await toServer)[0].toString(), 'ping')
  const toClient = event(client, 'message')
  server.send(Buffer.from('pong'))
  assert.equal((await toClient)[0].toString(), 'pong')
  client.close()
  await event(server, 'close')
})
