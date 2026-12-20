/**
 * Transcript-bound session keys (`bindTranscript`, ClientHello flag 0x10).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import net from 'node:net'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { mlDsa, mlDsa87 } from 'kxco-post-quantum'
import { initiatorHandshake, responderHandshake } from '../src/handshake.js'
import { wrapStream } from '../src/stream.js'
import { deriveKeys, ML_KEM_768, ML_KEM_1024 } from '../src/primitives.js'
import { KxcoPqTlsError, ERR_RESPONDER_CANNOT_BIND_TRANSCRIPT } from '../src/errors.js'
import * as pkg from '../src/index.js'
// Releases on npm before the binding flag, unmodified.
import * as v140 from 'kxco-pq-tls-140'
import * as v124 from 'kxco-pq-tls-124'

const enc = (s) => new TextEncoder().encode(s)
const outcome = (p) => p.then((value) => ({ value }), (error) => ({ error }))
const quick = { handshakeTimeoutMs: 3000 }
const id65 = () => mlDsa.ml_dsa65.keygen()
const id87 = () => mlDsa87.ml_dsa87.keygen()

// An in-memory link: recv(n) returns exactly n bytes, as a stream does. Each
// message passes through tamper(role, index, data) on its way.
function link(tamper = (_role, _index, data) => data) {
  const pipe = () => {
    let buf = Buffer.alloc(0)
    let closed = null
    const waiting = []
    const pump = () => {
      while (waiting.length && buf.length >= waiting[0].n) {
        const { n, resolve } = waiting.shift()
        resolve(buf.subarray(0, n))
        buf = buf.subarray(n)
      }
      if (closed) while (waiting.length) waiting.shift().reject(closed)
    }
    return {
      push(d) { buf = Buffer.concat([buf, d]); pump() },
      read(n) { return new Promise((resolve, reject) => { waiting.push({ n, resolve, reject }); pump() }) },
      close() { closed = new Error('link closed'); pump() },
    }
  }
  const toResp = pipe()
  const toInit = pipe()
  const sent = { initiator: [], responder: [] }
  const send = (role, to) => async (data) => {
    const index = sent[role].push(Buffer.from(data)) - 1
    to.push(tamper(role, index, Buffer.from(data)))
  }
  return {
    sent,
    initiatorSend: send('initiator', toResp), initiatorRecv: (n) => toInit.read(n),
    responderSend: send('responder', toInit), responderRecv: (n) => toResp.read(n),
    close() { toResp.close(); toInit.close() },
  }
}

// Runs both sides; a side that fails closes the link, as wrapStream does.
async function both(l, initOpts, respOpts, responder = responderHandshake) {
  const closing = (p) => p.catch((err) => { l.close(); throw err })
  const [init, resp] = await Promise.all([
    outcome(closing(initiatorHandshake(l.initiatorSend, l.initiatorRecv, { ...quick, ...initOpts }))),
    outcome(closing(responder(l.responderSend, l.responderRecv, { ...quick, ...respOpts }))),
  ])
  return { init, resp }
}

function socketPair() {
  return new Promise((resolve, reject) => {
    let clientSock
    const server = net.createServer((serverSock) => { server.close(); resolve([clientSock, serverSock]) })
    server.listen(0, '127.0.0.1', () => {
      clientSock = net.connect(server.address().port, '127.0.0.1')
      clientSock.once('error', reject)
    })
    server.once('error', reject)
  })
}

// ---------------------------------------------------------------------------
// The key schedule
// ---------------------------------------------------------------------------

test('deriveKeys with a hello digest: HKDF info is the bound label then the digest', () => {
  const ssKem = new Uint8Array(32).fill(0x11)
  const ssDh  = new Uint8Array(32).fill(0x22)
  const salt  = new Uint8Array(64).fill(0x33)
  const digest = sha256(enc('hellos'))
  const cases = [[ML_KEM_768, 'kxco-pq-tls-v1-bound'], [ML_KEM_1024, 'kxco-pq-tls-v1-ml-kem-1024-bound']]
  for (const [set, label] of cases) {
    const ikm = new Uint8Array(64)
    ikm.set(ssKem)
    ikm.set(ssDh, 32)
    const info = new Uint8Array([...enc(label), ...digest])
    const base = hkdf(sha256, ikm, salt, info, 32)
    const bound = deriveKeys(ssKem, ssDh, salt, set, digest)
    assert.deepEqual(bound.keyC2S, hkdf(sha256, base, new Uint8Array(0), enc('kxco-pq-tls-v1-c2s'), 32), set.name)
    assert.deepEqual(bound.keyS2C, hkdf(sha256, base, new Uint8Array(0), enc('kxco-pq-tls-v1-s2c'), 32), set.name)
    // Different from the unbound keys for the same secrets, and from another digest.
    const unbound = deriveKeys(ssKem, ssDh, salt, set)
    assert.notDeepEqual(bound.keyC2S, unbound.keyC2S, set.name)
    const other = deriveKeys(ssKem, ssDh, salt, set, sha256(enc('other hellos')))
    assert.notDeepEqual(bound.keyC2S, other.keyC2S, set.name)
  }
})

test('deriveKeys refuses a hello digest that is not 32 bytes', () => {
  const z = new Uint8Array(32)
  for (const bad of [new Uint8Array(31), new Uint8Array(33), 'digest', [1, 2]]) {
    assert.throws(() => deriveKeys(z, z, new Uint8Array(64), ML_KEM_768, bad), KxcoPqTlsError)
  }
})

test('the package exports ERR_RESPONDER_CANNOT_BIND_TRANSCRIPT', () => {
  assert.equal(pkg.ERR_RESPONDER_CANNOT_BIND_TRANSCRIPT, 'ERR_KXCO_PQ_TLS_RESPONDER_CANNOT_BIND_TRANSCRIPT')
  assert.equal(ERR_RESPONDER_CANNOT_BIND_TRANSCRIPT, pkg.ERR_RESPONDER_CANNOT_BIND_TRANSCRIPT)
})

// ---------------------------------------------------------------------------
// Handshakes
// ---------------------------------------------------------------------------

test('bound handshakes agree in every combination of ML-KEM set and identity', async () => {
  const identities = [
    ['no identities', {}, {}],
    ['ML-DSA-65 both', { identity: id65() }, { identity: id65() }],
    ['ML-DSA-87 both', { identity: id87() }, { identity: id87() }],
  ]
  for (const kem of ['ml-kem-768', 'ml-kem-1024']) {
    for (const [name, i, r] of identities) {
      const what = `${kem}, ${name}`
      const l = link()
      const { init, resp } = await both(l, { ...i, kem, bindTranscript: true }, r)
      assert.ok(init.value, `${what}: initiator ${init.error?.message}`)
      assert.ok(resp.value, `${what}: responder ${resp.error?.message}`)
      assert.deepEqual(init.value.txKey, resp.value.rxKey, what)
      assert.deepEqual(init.value.rxKey, resp.value.txKey, what)
      // The request is in the ClientHello; the ServerHello echoes and confirms it.
      assert.ok(l.sent.initiator[0][1] & 0x10, `${what}: ClientHello flag`)
      assert.ok(l.sent.responder[0][1] & 0x10, `${what}: ServerHello echo`)
      assert.ok(l.sent.responder[0][1] & 0x20, `${what}: ServerHello confirmation`)
    }
  }
})

test('without bindTranscript the hellos and keys are what 2.1.0 sends and derives', async () => {
  const l = link()
  const { init, resp } = await both(l, {}, {})
  assert.deepEqual(init.value.txKey, resp.value.rxKey)
  assert.equal(l.sent.initiator[0][1], 0x08)  // ML-KEM-1024 only
  assert.equal(l.sent.responder[0][1], 0x08)
})

test('the request removed from the ClientHello in transit: the initiator refuses', async () => {
  const l = link((role, index, data) => {
    if (role === 'initiator' && index === 0) data[1] &= ~0x10
    return data
  })
  const { init } = await both(l, { bindTranscript: true }, {})
  assert.equal(init.error?.code, ERR_RESPONDER_CANNOT_BIND_TRANSCRIPT)
  assert.match(init.error.message, /did not confirm transcript-bound keys/)
})

test('the confirmation removed from the ServerHello in transit: the initiator refuses', async () => {
  const l = link((role, index, data) => {
    if (role === 'responder' && index === 0) data[1] &= ~0x20
    return data
  })
  const { init } = await both(l, { bindTranscript: true }, {})
  assert.equal(init.error?.code, ERR_RESPONDER_CANNOT_BIND_TRANSCRIPT)
})

test('the request added to a ClientHello in transit: the initiator refuses the echo', async () => {
  const l = link((role, index, data) => {
    if (role === 'initiator' && index === 0) data[1] |= 0x10
    return data
  })
  const { init } = await both(l, {}, {})
  assert.equal(init.error?.message, 'ServerHello: unknown flags 0x38')
})

test('a bindTranscript option that is not a boolean is refused before anything is sent', async () => {
  let sent = 0
  const send = async () => { sent++ }
  const recv = () => new Promise(() => {})
  for (const bad of ['yes', 1, null, {}]) {
    await assert.rejects(initiatorHandshake(send, recv, { bindTranscript: bad }), KxcoPqTlsError, String(bad))
  }
  assert.equal(sent, 0)
})

// ---------------------------------------------------------------------------
// Against releases from npm that predate the flag
// ---------------------------------------------------------------------------

test('a bound initiator meets a 1.4.0 responder: refused, and the initiator says why', async () => {
  for (const kem of ['ml-kem-768', 'ml-kem-1024']) {
    const [c, s] = await socketPair()
    const [init, resp] = await Promise.all([
      outcome(wrapStream(c, { role: 'initiator', kem, bindTranscript: true, ...quick })),
      outcome(v140.wrapStream(s, { role: 'responder', ...quick })),
    ])
    assert.ok(resp.error, `${kem}: 1.4.0 refuses the flag`)
    assert.equal(init.error?.code, ERR_RESPONDER_CANNOT_BIND_TRANSCRIPT, kem)
    assert.ok(init.error.cause, `${kem}: the original error is kept`)
    c.destroy()
    s.destroy()
  }
})

test('a bound initiator meets a 1.2.4 responder, which ignores the flag: refused', async () => {
  const [c, s] = await socketPair()
  const [init, resp] = await Promise.all([
    outcome(wrapStream(c, { role: 'initiator', kem: 'ml-kem-768', bindTranscript: true, ...quick })),
    outcome(v124.wrapStream(s, { role: 'responder', ...quick })),
  ])
  // 1.2.4 copies the ClientHello flags, so it echoes the request without
  // confirming it: the initiator refuses at the ServerHello.
  assert.equal(init.error?.code, ERR_RESPONDER_CANNOT_BIND_TRANSCRIPT, init.error?.message)
  assert.match(init.error.message, /did not confirm/)
  if (init.value) init.value.destroy()
  if (resp.value) resp.value.destroy()
  c.destroy()
  s.destroy()
})

test('a 1.4.0 initiator still connects to this responder', async () => {
  const [c, s] = await socketPair()
  const [client, server] = await Promise.all([
    v140.wrapStream(c, { role: 'initiator', ...quick }),
    wrapStream(s, { role: 'responder', ...quick }),
  ])
  const got = new Promise((res) => server.once('data', res))
  client.write('from 1.4.0')
  assert.equal((await got).toString(), 'from 1.4.0')
  client.destroy()
  server.destroy()
  c.destroy()
  s.destroy()
})

test('wrapStream: a bound channel carries data both ways', async () => {
  const [c, s] = await socketPair()
  const [client, server] = await Promise.all([
    wrapStream(c, { role: 'initiator', bindTranscript: true }),
    wrapStream(s, { role: 'responder' }),
  ])
  const toServer = new Promise((res) => server.once('data', res))
  client.write('bound ping')
  assert.equal((await toServer).toString(), 'bound ping')
  const toClient = new Promise((res) => client.once('data', res))
  server.write('bound pong')
  assert.equal((await toClient).toString(), 'bound pong')
  client.end()
  server.end()
})
