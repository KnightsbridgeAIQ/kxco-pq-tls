# Changelog

## 2.2.2 (2026-12-23)

Dependencies. No change to the API or its behaviour.

- **`@noble/hashes` 2.5.0 to 2.5.1 and `@noble/curves` 2.5.0 to 2.5.2, pinned exactly.** hashes 2.5.1 fixes BLAKE3 digests for single inputs of 8 GiB or more and BLAKE2 on big-endian platforms; curves 2.5.1 hardens OPRF and rejects identity elements in FROST serialisation, and 2.5.2 fixes compilation under TypeScript 7.1. None of those paths is used here. `@noble/ciphers` 2.5.0 is already the latest.
- **`kxco-post-quantum` floor moves from `^1.15.0` to `^1.16.2`.** 1.16.1 refuses to sign with a `pqKid` that is not its key's fingerprint, and 1.16.2 takes `@noble/post-quantum` 0.8.1 through the NIST ACVP gate. With the floor raised, this package can no longer be installed beside an older core.
- **`fast-check` 4.11.1 to 5.0.1 (development only).** In 5.0, `fc.assert` returns a promise and the default export is gone. `test/property.test.js` now imports the namespace and awaits every assertion; without that, a property that failed would have passed unnoticed. The harness self-test, which requires a false property to fail, now awaits the rejection.
- **CI.** `github/codeql-action/upload-sarif` moves to its current pinned commit.

## 2.2.1 (2026-12-20)

Dependencies. No source file changed and the API is the same.

- `kxco-post-quantum` dependency floor moves from `^1.14.0` to `^1.15.0`, the current release. It pins `@noble/post-quantum` 0.8.0, and its own `verify` functions still return false on a signature of the wrong length.
- Development dependency fast-check 4.11.0 to 4.11.1.

## 2.2.0 (2026-12-20)

**Transcript-bound session keys, `bindTranscript`.** The session keys came from the two shared secrets, with both X25519 public keys as the HKDF salt. When both sides authenticate, the ML-DSA signatures cover the full hellos, but without mutual authentication nothing bound the whole handshake into the keys. With `bindTranscript: true` on the initiator, the HKDF info becomes a label of its own followed by SHA-256(ClientHello || ServerHello), so the keys depend on every byte of both hellos: the version, the flags, the ML-KEM encapsulation key and ciphertext, and both X25519 keys. Raised in #42.

- **On the wire.** ClientHello flag bit 4 asks for binding. The responder echoes it and confirms with ServerHello bit 5. The labels are `kxco-pq-tls-v1-bound` for ML-KEM-768 and `kxco-pq-tls-v1-ml-kem-1024-bound` for ML-KEM-1024, so bound and unbound key schedules never meet.
- **A confirmation bit, not just the echo.** A responder on 1.2.4 or earlier copies the ClientHello flags into its ServerHello without reading them. An echo alone would look like agreement from a responder that derived unbound keys, so the initiator requires bit 5.
- **No fallback.** An initiator that asked refuses a ServerHello without the confirmation, and a closed connection or a passed deadline while it waits, with `KxcoPqTlsError` code `ERR_RESPONDER_CANNOT_BIND_TRANSCRIPT`, newly exported, keeping any original error on `cause`. A fallback to unbound keys would be a downgrade anyone able to cut the connection could force. Removing the request or the confirmation in transit is refused, and so is adding the request to a hello that did not make it.
- **Responders accept both.** A responder on 2.2.0 answers a bound hello with bound keys and any other hello exactly as 2.1.0 does.
- **Off by default in 2.x.** A responder on 2.1.0 or earlier cannot confirm, so turning it on by default would cut every upgraded initiator off from older responders. Upgrade responders to 2.2.0, then set `bindTranscript: true`. A later major release turns it on by default, as 2.0.0 did for ML-KEM-1024 after 1.5.0 responders could read it.
- **Unchanged without the option.** An initiator that does not set it sends the hellos 2.1.0 sends and derives the same keys.
- **Tests.** `test/binding.test.js` adds 13: the bound derivation against a direct HKDF computation for both ML-KEM sets; bound handshakes in every combination of ML-KEM set and identity; the request or confirmation removed or added in transit; the option checked before anything is sent; a bound initiator against the 1.4.0 and 1.2.4 releases from npm; and a 1.4.0 initiator against this responder. The test that used flag bit 4 as an unknown flag now uses bit 5 of the ClientHello.


## 2.1.0 (2026-12-20)

The wire protocol is unchanged: 2.1.0 connects to every version 2.0.1 connects to, and derives the same keys.

**Each session key has a usage limit.** A channel used one AES-256-GCM key each way for as long as it stayed open, with nothing to bound how much it protected. A record now costs 16 × (⌈length / 16⌉ + 1) bytes, its AES blocks plus one for the tag, against a limit of 2^38 bytes (256 GiB, 2^34 blocks) per key. That is under the AES-GCM figure in RFC 8446 section 5.5, 2^24.5 full-size records or about 2^34.5 blocks. Counting blocks bounds a stream of tiny records as well as large ones.

- A send that would pass the limit is refused before anything is encrypted, and a peer that sends past it is cut off. The channel closes with `KxcoPqTlsError` code `ERR_KEY_USAGE_LIMIT`, newly exported. Open a new channel: its handshake makes new keys.
- `keyUsageLimit`, a new option to `wrapStream` and `wrapWebSocket`, sets a lower limit. It takes an integer from 32 to 2^38; anything else is refused before anything is sent.
- In-band rekeying, which would keep a channel open past the limit, would change the protocol and is not in this release.

**Secrets are wiped.** Best effort, since a garbage-collected runtime and the dependencies may hold copies this package cannot reach.

- The handshake overwrites its ephemeral ML-KEM and X25519 secret keys and both shared secrets once the session keys are derived, and the session keys as well if the handshake then fails. `deriveKeys` overwrites its intermediate key material.
- A stream overwrites its session keys when it closes, is destroyed or fails.
- A `PqTlsWebSocket` overwrites its sending key on `close()`, and its receiving key when the WebSocket closes, so messages the peer sent before it saw the close are still delivered.
- `initiatorHandshake` and `responderHandshake` return their session keys to the caller, who wipes them.

**Behaviour changes.**

- A stream that fails after the handshake, on a frame that does not authenticate, a socket error or the usage limit, now destroys its socket. Before, the socket was left open after the channel had failed.
- `PqTlsWebSocket.send()` after `close()` throws `KxcoPqTlsError`. Before, it encrypted a frame and handed it to the closing WebSocket, which dropped it or failed.

**Tests.** `test/limits.test.js` adds 17: the record cost and the limit's bounds; that the default is under the RFC 8446 figure; that `deriveKeys` gives the same keys as before; the limit enforced exactly, sending and receiving, over streams and WebSockets; and the keys wiped after a clean close, a failure and `close()`.


## 2.0.1 (2026-10-29)

Dependencies and documentation. No source file changed and the API is the same.

- `kxco-post-quantum` dependency floor moves from `^1.11.1` to `^1.13.0`, the current release.
- TLS.md cites RFC 10024 (August 2026) as the standard for `X25519MLKEM768`. It cited RFC 9370, which covers IKEv2, not TLS.
- TLS.md names ML-DSA-87 beside ML-DSA-65 as the identity layer.

## 2.0.0 (2026-10-10)

**Breaking: an initiator sends ML-KEM-1024 by default.** With no `kem` option
its ClientHello declares ML-KEM-1024 (NIST FIPS 203, security category 5) and
both hellos are 1602 bytes. A responder on 1.4.0 or earlier cannot read that
hello, so a 2.0.0 initiator does not connect to one unless it passes
`kem: 'ml-kem-768'`. Upgrade responders to 1.5.0 or later first. The README's
version compatibility table shows every pairing.

**`kem: 'ml-kem-768'` keeps the 1.4.0 handshake.** An initiator given it sends
exactly what 1.4.0 sends and derives the same keys, so it reaches responders on
every earlier version that 1.4.0 reaches.

**There is no automatic fallback to ML-KEM-768.** A fallback would be a
downgrade path, since anyone able to cut a connection could push both ends
down to ML-KEM-768. A caller chooses `kem: 'ml-kem-768'` explicitly for a
responder that needs it.

**An initiator says why an older responder failed it, with a stable code.**
While an ML-KEM-1024 initiator waits for the ServerHello, two failures are
explained, and both carry `err.code === ERR_RESPONDER_CANNOT_READ_ML_KEM_1024`
(`'ERR_KXCO_PQ_TLS_RESPONDER_CANNOT_READ_ML_KEM_1024'`), exported, with the
original error kept as `cause`. The code is for diagnosis.

- The connection closes: "the responder closed after an ML-KEM-1024 hello; a
  responder on kxco-pq-tls 1.4 or earlier cannot read it: upgrade it, or pass
  kem: 'ml-kem-768'". A responder on 1.3.0 or 1.4.0 refuses the hello and
  closes without answering, and 1.2.4 does the same over a WebSocket.
- The deadline passes: "no valid ML-KEM-1024 ServerHello before the deadline;
  likely cause: a responder on kxco-pq-tls 1.2.4 or earlier ignores the
  ML-KEM-1024 flag, and one on 1.3 or 1.4 refuses it: upgrade the responder,
  or pass kem: 'ml-kem-768'". The cause is stated as likely because a slow or
  silent peer looks the same. A responder on 1.2.4 or earlier does not check
  the flag and answers over a stream with a 1122-byte ML-KEM-768 ServerHello,
  so the wait for a 1602-byte one runs into the deadline. The `cause` is the
  `ERR_HANDSHAKE_TIMEOUT` error.

A close or a deadline alone cannot show why the responder failed, so the same
errors also appear when, for example, a responder holding an identity refuses
an initiator without one. An ML-KEM-768 initiator, and any deadline after a
usable ServerHello, still report `ERR_HANDSHAKE_TIMEOUT` or the transport's
error as before.

**A malformed hello over a WebSocket is refused at once.** `wrapWebSocket`
tells its responder that each read is a whole message, so a 1218-byte
ClientHello that declares ML-KEM-1024 is refused with
`ClientHello: expected 1602 bytes, got 1218` instead of waiting for 384 more
bytes until the deadline. Through `responderHandshake` with a recv of your own
the semantics of recv are unknown, so the rest is still read as on a stream;
the README says so.

The tests run against kxco-pq-tls 1.2.4 from npm as well as 1.4.0, both
installed as devDependency aliases. Responders are otherwise unchanged from
1.5.0: they accept both sets and answer in the one the initiator chose. The
typings give the new default, the code and `cause`.

## 1.5.0 (2026-10-10)

**ML-KEM-1024 for the session key, when the initiator asks for it.** An
initiator given `kem: 'ml-kem-1024'` combines ML-KEM-1024 (NIST FIPS 203,
security category 5) with X25519. It declares the set in bit 3 of its
ClientHello, and both hellos are 1602 bytes. The session key takes its own HKDF
label, `kxco-pq-tls-v1-ml-kem-1024`. The default stays ML-KEM-768.

**A responder accepts both sets** and answers in the one the initiator chose,
echoing bit 3 in its ServerHello. On a stream it reads the 1218-byte hello as
before and reads the other 384 bytes only when bit 3 is set. Over a WebSocket,
or any transport that hands over a whole message per read, it takes a 1218 or
1602-byte hello by its flag. Both hellos are inside the transcript each side
signs, so with mutual authentication a bit 3 changed in flight fails the
Finished check.

**Without `kem: 'ml-kem-1024'` nothing changes on the wire.** Every message,
flag and key label is what 1.4.0 sends and derives, so 1.5.0 and 1.4.0
interoperate in both roles. A responder on 1.4.0 or earlier cannot read an
ML-KEM-1024 hello, so upgrade responders first. The README has a version
compatibility table.

A `kem` value other than `'ml-kem-768'` or `'ml-kem-1024'` is refused with
`KxcoPqTlsError` before anything is sent. The typings add `kem` to
`ChannelOptions` and `HandshakeOptions`.

The tests run the handshake against kxco-pq-tls 1.4.0 from npm over TCP, over
WebSockets, and through the handshake functions on a transport of their own.

## 1.4.0 (2026-10-09)

Runtime support. No change to the API or its behaviour.

**Node.js 22.12 or later is required.** `engines.node` moves from `>=20.19`
to `>=22.12`. Node 20 reached end of life on 30 April 2026. 22.12 is the
first Node 22 release that loads ES modules through `require()` without a
flag, the same property the 20.19 floor provided.

**CI tests every change on Node 22, 24 and 26.** It tested Node 20, 22 and 24 before.

**Releases are built on Node 26**, where they were built on Node 22.
Node 26 ships npm 11.20, which already carries Trusted Publishing, so the
release job no longer downloads npm 11 separately.

## 1.3.0 (2026-10-07)

**ML-DSA-87 identities.** Mutual authentication takes an ML-DSA-87 or an
ML-DSA-65 keypair (NIST FIPS 204), and ML-DSA-87 is the recommended set for new
identities. Each side's public key sets its parameter set: 2592 bytes is
ML-DSA-87 and 1952 bytes is ML-DSA-65. The two sides may use different sets, so
a server can move to ML-DSA-87 while its clients still hold ML-DSA-65 keys, and
the reverse. `peerPublicKey` takes a key of either set.

Each side declares its set in a flag of the hello it sends: bit 1 of the
ClientHello for the initiator, bit 2 of the ServerHello for the responder. The
peer reads the Finished frame at the declared size, 7236 bytes on the wire for
ML-DSA-87 and 5278 for ML-DSA-65. Both hellos are inside the transcript each
side signs, so each signature covers the set each side declared. A Finished
frame of the wrong size for its sender's declared set is refused. A pinned
`peerPublicKey` fixes the set the peer must declare, and a peer that declares
the other set is refused before this side signs.

An identity or `peerPublicKey` of any other length is refused with
`KxcoPqTlsError` before anything is sent, as is an identity whose secret key is
the wrong length for its public key's set. A hello carrying a flag this version
does not know is refused.

With ML-DSA-65 at both ends the set flags are clear, and every message has the
layout and flags 1.2.4 sends: 1.3.0 and 1.2.4 interoperate in both roles, with
ML-DSA-65 identities and without identities. ML-DSA-87 on either side needs
1.3.0 at both ends.

## 1.2.4

Mutual authentication completes over TCP sockets and WebSockets. The stream
reader keeps a handshake message that arrives together with the next one, and
`wrapWebSocket` keeps every message that arrives during the handshake.

The channel exposes `peerPublicKey`, the ML-DSA-65 key the peer proved, or
`undefined` without mutual authentication, and the `peerPublicKey` option pins
the key the peer must prove. A responder holding an identity refuses an
initiator that does not request mutual authentication.

Each side's Finished signature names the side that signs. After mutual
authentication, records start at sequence 1, because the Finished frames use
sequence 0 under the same keys.

A failed handshake closes the connection: `wrapStream` destroys the socket and
`wrapWebSocket` closes the WebSocket. `wrapWebSocket` switches a native
WebSocket's `binaryType` from `'blob'` to `'arraybuffer'`. The encrypted stream
resumes its socket when read, so `pipe()`, `for await` and large messages
deliver everything.

Sessions without identities are unchanged on the wire and interoperate with
1.2.3. Mutual authentication needs 1.2.4 at both ends.

**The npm page leads with what the package proves.** The first screen now says why a
recorded session is what a harvest-now-decrypt-later adversary keeps, in the
words of Executive Order 14412, how the hybrid key exchange closes it, the
evidence underneath it and the migration dates set by NIST, Executive Order
14412, OMB M-26-15 and the UK NCSC.

A family table maps every KXCO package to the job it does, and a new For
institutions section sets out the operated services and how to reach us. The
evidence documents are unchanged and linked from the page.

The stream and WebSocket quick starts now show a message and its reply, and the
mutual authentication example is one file with both ends.

Every GitHub Action in CI is now pinned by commit SHA, as the page states.

A NOTICE file names the copyright owner, Knightsbridge Financial Ltd, trading
as KXCO, and ships in the package, so anyone who redistributes it carries the
attribution, as section 4(d) of the Apache License requires.

## 1.2.3

The handshake deadline added in 1.2.2 could not fire.

Its timer was `unref`'d, so it could not hold the event loop open. In a process
where the handshake is the only pending work, the loop drains and the timer
never runs: the deadline silently does nothing, which is the exact hang it was
written to prevent. The option was accepted, documented and inert.

It surfaced as four failing tests on Node 20 and 22, where the runner reported
that promise resolution was still pending while the event loop had already
resolved. Node 24 masked it. That is why **1.2.2 was tagged but never published
to npm**: its release build failed on `npm test` and the version does not exist
on the registry. Upgrade from 1.2.1 straight to 1.2.3.

Holding the loop open is bounded. Both handshakes clear the timer in a `finally`
block, so it lives no longer than the handshake does.

CI now reports a failing assertion as a workflow annotation rather than only in
the run log, because downloading a run log needs admin rights on the repository
and the failure was visible but unreadable without them.

## 1.2.2

A handshake that could never complete now fails instead of waiting.

**`handshakeTimeoutMs`, default 30000.** A side configured with an `identity`
sets the auth flag and waits for a `Finished` frame. A peer with no identity of
its own never sends one: it completes the handshake and moves on. Both ends
believe they are correctly configured and the initiator sits there. `recv`
belongs to the caller, so nothing in this package could bound that wait.

It is bounded now, and distinguishable:

```js
import { ERR_HANDSHAKE_TIMEOUT } from 'kxco-pq-tls'
if (err.code === ERR_HANDSHAKE_TIMEOUT) { /* ... */ }
```

The deadline covers the handshake as a whole rather than each message, so a peer
that dribbles bytes cannot hold the connection open by resetting a per-message
timer. `handshakeTimeoutMs: 0` restores the previous unbounded behaviour.

This changes a default. A deployment that relied on an unbounded handshake, for
a peer that legitimately takes more than 30 seconds to answer, needs to set the
option. Nothing else about the handshake, the wire format or the session
changes, and 1.2.1 and 1.2.2 interoperate in both directions.

The signal is narrower than a bare timeout, which is what makes it worth acting
on. It fires only once a peer has accepted the connection and then not sent the
expected frame. A peer speaking a different protocol fails earlier and
differently, on a version byte or a frame length; a peer that was never
reachable fails before the handshake begins, in the caller's socket. In practice
this error means a configuration mismatch, and the message says so.

**ASSESSMENT.md.** Where this package's boundary falls, what cryptographic
agility it has beyond what the primitives provide, and what constrains its
lifecycle. It references the `kxco-post-quantum` evidence rather than restating
it, because a second copy of a conformance claim invites the reader to count it
twice.

**An evidence bundle.** `npm run evidence` records identity, this package's own
tests, its SBOM, registry signature verification, and the `kxco-post-quantum`
version actually installed rather than the range declared.

## 1.2.1

Documentation and a dependency refresh. No source change.

**ASSESSMENT.md.** Where this package's boundary falls, what cryptographic
agility it has beyond what the primitives provide, and what constrains its
lifecycle. It references the `kxco-post-quantum` evidence rather than restating
it, because a second copy of a conformance claim invites the reader to count it
twice.

**`npm run evidence` now exists.** The README already told you to run it and
there was no such script, so the command failed for anyone who followed it.
The bundle records identity, this package's own tests, its SBOM, registry
signature verification, and the `kxco-post-quantum` version actually installed
rather than the range declared.

**`kxco-post-quantum` refreshed to 1.7.2**, from 1.4.0 in the previous
lockfile. Within the existing range, so no declared dependency changed. Tests
pass unchanged.

## 1.2.0

Documentation and positioning. No code change: the handshake, the API and the
wire format are untouched, and all 22 tests pass unchanged.

### New TLS.md

The exact Node, nginx and OpenSSL settings to get `X25519MLKEM768` on the wire
for `relay.kxco.ai` and `chain.kxco.ai`, and — the part that actually matters —
the one command that proves the group was negotiated rather than silently
skipped.

Everything in it was measured on OpenSSL 3.5.6 with Node 26.1.0, not read off a
specification. One measured finding is worth repeating here: **on a Node
server, `groups` is a preference, not a restriction.** A Node server configured
with the PQ group only still accepts a client that offers only X25519, and
completes the handshake on a classical group. The same test against
`openssl s_server -groups X25519MLKEM768` fails the handshake with alert 40. If
you need refusal, terminate TLS in front of Node.

`getEphemeralKeyInfo()` returns `{}` for this group and cannot tell you what
was negotiated. `openssl s_client ... | grep "Negotiated TLS1.3 group"` can.
No output means no hybrid group.

### Repositioned

The README now says, at the top, that **for HTTPS you do not want this
package** — you want TLS with `X25519MLKEM768`, which is standardised, reviewed
by the whole ecosystem, and a configuration change rather than a library.

This package is for what TLS does not cover: mutual ML-DSA-65 identity over a
channel you already have. Two Node processes on a socket that is not HTTP. A
WebSocket where both ends must prove which key they hold rather than which
certificate a CA signed.

The two are complementary: TLS protects the channel, this proves which key is
at the other end of one TLS does not reach.

### Corrected

The Security section claimed all the Noble libraries were "independently
audited by Cure53 (2024)". `@noble/curves` was audited by Trail of Bits
(Feb 2023), Kudelski (Sep 2023) and Cure53 (Sep 2024); `@noble/ciphers` by
Cure53 (Sep 2024); `@noble/post-quantum` is maintainer-audited. Corrected in the README and in
`.socket.yml`. The `quantum-safe` keyword is removed from the manifest.


## 1.0.0 — 2026-05-24

Initial release.

### Added
- `wrapStream(socket, options)` — wrap any Node.js Duplex (net.Socket, etc.) with a PQ-TLS channel
- `wrapWebSocket(ws, options)` — wrap a WebSocket (ws package or native API) with a PQ-TLS channel
- Hybrid key exchange: ML-KEM-768 (post-quantum) + X25519 (classical) combined via HKDF
- AES-256-GCM data encryption with per-sequence-number nonces (replay protection)
- Separate encryption keys per direction (C2S / S2C) — cross-channel forgery impossible
- Optional mutual authentication via ML-DSA-65 identity keys (opt-in per connection)
- Cloudflare Workers compatible (pure JS, no native addons, Web Crypto via @noble/ciphers)
- `initiatorHandshake` / `responderHandshake` — low-level API for custom transports
- 20+ tests: crypto primitives, in-memory handshake, TCP stream E2E, tamper detection
