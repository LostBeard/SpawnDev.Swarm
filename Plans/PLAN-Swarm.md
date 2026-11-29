# Plan: SpawnDev.Swarm - membership, identity, authority and transport for trusted devices

**Authors:** TJ (Captain) + Seven. **Security review:** Data (required before anything builds on the handshake).
**Date:** 2026-11-29
**Status:** Spec for review. Nothing built yet.
**Context:** `SpawnDev.Hive/Plans/PLAN-Hive.md` (github.com/LostBeard/SpawnDev.Hive). Swarm is the layer under both SpawnDev.Hive and SpawnDev.ILGPU.P2P, and it depends on neither.

---

## Scope

Swarm answers four questions for a set of trusted devices on WebRTC:
1. **Who is this peer?** It must prove it holds an enrolled device key, on this exact connection.
2. **What may it do?** Its role comes from an owner-signed registry, and is checked on every message.
3. **Who coordinates?** A term-numbered lease held by the top-ranked authenticated member.
4. **How do bytes move?** Framed control messages and chunked bulk payloads with flow control, without copying through the .NET heap.

**Non-goals for v1:** open or volunteer swarms, and Byzantine fault tolerance. Every member is enrolled by the owner. A compromised enrolled device is handled by revocation, not by consensus. The wire format leaves room for open swarms later (a `TrustTier` field, and optional per-result signatures).

## Why this is built new

Data's review of `SpawnDev.ILGPU.P2P` (2026-11-29; detail in PLAN-Hive.md) found:
- identity is self-claimed, with no proof of possession;
- there is no replay protection, and signatures cover serializer output;
- the registry is accepted unverified in several paths;
- handlers skip authorization;
- the election is never triggered;
- there is no backpressure.

The 16 SecurityTests pass, so they do not cover any of this. Swarm keeps P2P's useful leaves and replaces its security layer. Every rule below has a test, and each test has been seen to fail with its guard disabled.

## Keys

| Key | Holder | Purpose |
|---|---|---|
| **Owner key** | the owner (Ed25519 software key for now; WebAuthn later, with SpawnDev_2 as reference) | Signs the registry and lease overrides |
| **Device key** | each device, generated on that device; the private key never leaves it | Proves membership in the handshake; signs messages that are relayed or persisted |

- **Hive id** = SHA-256 of the domain tag `SpawnDev.Swarm/v1/hive` plus the root owner public key. It names the hive and derives the signaling room.
- **Private key storage:** browser device keys are held through SpawnJS.Cryptography, non-extractable where the platform supports it. Desktop keys are protected with DPAPI on Windows and the platform keystore elsewhere. Which platforms support non-extractable Ed25519 in WebCrypto gets checked, not assumed, when this is built.
- **Signature fields** carry an algorithm id (`ed25519` now). A later `webauthn` id covers the WebAuthn envelope: a hardware key signs `authenticatorData || SHA-256(clientDataJSON)`, so the verifier checks that the challenge inside clientData is the hash of the canonical bytes.

## Canonical bytes

Nothing signed is JSON. Every signed structure has a fixed binary encoding:
- a domain-separation tag first, as a length-prefixed UTF-8 string such as `SpawnDev.Swarm/v1/registry`;
- then each field in a fixed order: integers little-endian at a fixed width, byte strings and UTF-8 strings length-prefixed (u32), lists count-prefixed;
- no optional-field ambiguity: an absent field is encoded as a present-flag byte.

One encoder and one decoder, with round-trip and cross-platform (browser and desktop) byte-equality tests. Signatures always cover the encoder's output, and the verifier checks against the bytes it re-encodes itself.

## Registry

```
Registry {
  HiveId, Seq (u64, strictly increasing), IssuedAt,
  Members[]     { DevicePub, Role, Priority (u16), Label, AddedAt },
  Owners[]      { OwnerPub, Label, AddedAt },
  Revocations[] { Pub, RevokedAt, Reason },
  Signer (OwnerPub), Sig
}
Role = Worker | Coordinator | Admin | Owner
```

- **Root of trust:** each device **pins** the root owner public key at pairing (below). The pin never changes from network input.
- **Accepting a registry** requires all of:
  1. `HiveId` matches;
  2. `Seq` is greater than the current verified seq;
  3. `Signer` is the pinned root, or an owner listed in the **current verified** registry;
  4. `Sig` verifies over the canonical bytes;
  5. at least one owner remains.

  Otherwise the registry is rejected and the attempt logged. There is no "accept anything when empty" path. A device without a verified registry accepts only a registry signed by the pinned root.
- **Role lookups** (`HasRole`) read only the current verified registry.
- **When a member is revoked**, any open connection authenticated as it is closed the moment the new registry verifies.
- **Admins** can request changes. Only an owner signs a registry, so admin authority is "ask an owner device to sign" (owner devices may auto-sign admin requests within policy).

## Pairing (enrollment)

The QR code is the out-of-band trust channel, and it has to be scanned physically.

1. The owner device shows a QR code containing `{ HiveId, RootOwnerPub, PairingToken (32 random bytes, single use, expires in minutes), signaling info }`.
2. The new device scans it, pins `RootOwnerPub`, generates its device key, and connects through signaling.
3. On that connection, the new device sends `EnrollRequest { DevicePub, Label, TokenProof }`, where `TokenProof = HMAC-SHA256(PairingToken, canonical(DevicePub, Label, DTLS binding))`. The DTLS binding is defined under the handshake.
4. Both screens show a **6-digit short authentication string** derived from a hash of the transcript: tokens, both device keys, both DTLS fingerprints. The owner confirms the strings match, then approves.
5. The owner device signs a new registry that adds the member (role Worker by default), and sends it to the new device. The new device verifies it against its pin.

Anyone who sees the QR code but is not the device on screen fails at step 4. A token is consumed on first use, whether or not it succeeded.

## Handshake (every connection, before anything else)

Run on the `swarm-ctl` data channel as soon as it opens, in both directions at once:

1. `Hello { Version, HiveId, DevicePub, Nonce (32 random bytes), RegistrySeq }`
2. `Proof { Sig_device( canonical("SpawnDev.Swarm/v1/handshake", HiveId, NoncePeer, NonceOwn, FpLocal, FpRemote, DevicePubOwn, DevicePubPeer) ) }`
   - `FpLocal` / `FpRemote` are the DTLS certificate fingerprints of this connection **as the signer sees them**.
   - The verifier rebuilds the bytes from its own view, with the fingerprints swapped.
   - A man in the middle terminates DTLS separately on each side, so the two sides see different fingerprints and the proof fails. This also defeats a malicious signaling tracker that rewrites SDP.
3. The verifier checks that the peer's `DevicePub` is an active, unrevoked member of its verified registry. If the peer's `RegistrySeq` is higher, it requests the registry and verifies it first, by the rules above.
4. **Until both proofs verify, only `Hello`, `Proof`, `RegistryRequest`, `RegistryResponse` and `EnrollRequest` (pairing only) are accepted.** Anything else closes the connection. A timeout also closes it.
5. On success, the session records the authenticated `DevicePub` and its current role. The role is re-read from the registry on every registry change.

**Prerequisite in SpawnDev.RTC (Rule 2):**
- An API that returns **the local and remote DTLS fingerprints that the DTLS layer actually verified**, on both platforms.
- Browser: the browser enforces that the remote certificate matches the SDP `a=fingerprint`, so the fingerprints come from the current descriptions.
- Desktop: we must **verify that the bundled SipSorcery fork rejects a remote certificate that does not match the SDP fingerprint**. If it does not, that gets fixed in SpawnDev.RTC first, because without it the binding means nothing.
- Today SpawnDev.RTC exposes the descriptions but no fingerprint API. RTC is not held on the board; whoever edits it claims it there first.

## Messages after the handshake

```
Envelope { Type (u16), MsgId (16 random bytes), Seq (u64 per connection, strictly increasing), Timestamp, Payload }
```

- **Direct-link messages** rely on DTLS (integrity and confidentiality to the authenticated peer) and need no signature of their own. A `Seq` that is not strictly increasing closes the connection.
- **Relayed or persisted messages** carry the originator's device signature over canonical bytes with their own domain tag. These are messages that outlive the link or are forwarded: the registry, leases, role-change requests, revocation notices. Receivers keep a seen-`MsgId` window and reject timestamps outside the allowed skew.

## Authorization: one gate, nothing is exempt

- Every message type is registered with a **minimum role** in one table. The dispatcher checks the authenticated session role before calling any handler.
- The API shape makes a handler without a declared role unreachable: there is no registration overload without one.
- A table-driven test sends every message type from every role and asserts accept or reject. It fails when a new type is added without a row.

## Coordination: term and lease

- **Eligible:** authenticated, online members with role at least Coordinator, ranked by registry `Priority` (descending), then by `DevicePub` bytes.
- **Holding the lease:** the coordinator broadcasts `Lease { Term, CoordinatorPub, ExpiresAt }`, signed with its device key, and renews it every L/3.
- **Accepting a lease:** a member accepts it only if the signer is eligible, and either the term is higher than the current one, or the term is equal and the signer ranks at least as high.
- **Expiry:** when the lease expires without renewal, the top-ranked online eligible member claims `Term + 1`.
- **Partition heal:** the higher term wins, and on an equal term the higher rank wins. This is deterministic, with no quorum needed.
- **Owner override:** an owner device can sign a `Lease` at a new term naming any eligible member.
- **Coordinator state** (the Hive planner's) is soft state, rebuilt from fresh adverts after every takeover. Nothing needs durable consensus.

## Transport and flow control

- **RTC connections** come from SpawnDev.RTC. Signaling uses the WebTorrent tracker protocol (`SpawnDev.RTC.Signaling`) with a room derived from `HiveId`, or a self-hosted tracker. The tracker is untrusted: it sees IPs and the room hash, the handshake makes forged peers harmless, and denial of service remains possible.
- **Channels:** `swarm-ctl` (ordered, reliable) carries the handshake, control and cancel. `swarm-bulk` (ordered, reliable) carries payloads, so a large tensor never delays a cancel.
- **Chunks** are at most 64 KiB, well under Chrome's 256 KiB SCTP message cap. Outbound sends wait on `bufferedAmountLowThreshold`. Inbound queues are bounded per peer, and a peer that overruns its queue is closed rather than buffered without limit.
- **Bulk API:** sends take `TypedArray`, ILGPU-buffer-backed and pooled-buffer overloads that share one path. **There is no public `byte[]` overload** (Rule 4). On the Wasm backend, buffers in a `SharedArrayBuffer` take exactly one JS-side copy into a non-shared `ArrayBuffer` before `send()`, which rejects shared views. The line that does it says so in a comment.

## What comes from P2P (lifted, then fixed)

- `SwarmIdentity` / `KeyRegistry` / `RoleAssignment` data shapes, rebuilt on canonical bytes and the acceptance rules above.
- `SwarmPolicy`, without `MaxTflops`.
- `PeerMessageQueue`, made bounded.
- `P2PBufferTransfer`'s chunk reassembly, with the `ReceiveChunk` bug fixed (a later chunk with a larger `TotalChunks` throws `IndexOutOfRange`, `P2PBufferTransfer.cs:90-102`) and the API reshaped away from `byte[]`.
- `P2PBinaryFrame`, with the generic message types split from the kernel types.
- A generic `PeerCapabilities` core. The GPU fields become a P2P extension, and Hive's adverts are its own extension.

P2P's coordinator, transport and election are not lifted. Data re-points P2P at Swarm.

## Tests: real connections, no mocks, each one red-checked

Desktop-to-desktop and browser-to-desktop over real SpawnDev.RTC:
1. Canonical encoding round-trips, and the bytes match between browser and desktop.
2. A forged `DevicePub` (claiming an enrolled key without holding it) is rejected.
3. A `Proof` replayed from an earlier connection is rejected (wrong nonces and fingerprints).
4. A relay peer that terminates DTLS on both sides (a real MITM) fails the handshake.
5. A registry is rejected when it has a bad signature, a lower or equal seq, a non-owner signer, the wrong hive id, or no owners left; also when the device has no registry and the signer is not the pinned root.
6. A device revoked mid-session has its open connection closed on the registry update.
7. The authorization table test: every message type from every role, accept or reject.
8. Before the handshake completes, every non-handshake message type closes the connection.
9. A repeated direct-link `Seq`, or a relayed message replayed within the window, is rejected.
10. Lease: killing the coordinator's process leads to takeover at `Term + 1`. After a partition heals, the higher term wins. An owner override works.
11. Flow control: a slow reader does not grow memory without bound, and an overrunning peer is closed.
12. Chunk reassembly: out-of-order chunks, a changing `TotalChunks`, duplicate chunks, and oversized totals.
13. Pairing: a used token is refused, an expired token is refused, and a mismatched short code blocks enrollment.

The harness follows SpawnDev.RTC's (PlaywrightMultiTest), so browser and desktop lanes run real connections.

## Open items

1. **SpawnDev.RTC fingerprint API**, and the desktop check that the SipSorcery fork enforces the SDP fingerprint (prerequisite above).
2. **Non-extractable Ed25519 in WebCrypto:** which browsers support it, checked when built.
3. **Lease timing (L):** measured against real reconnect times, not picked by hand.
