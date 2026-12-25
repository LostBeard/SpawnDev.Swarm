# Plan: SpawnDev.Swarm - membership, identity, authority and transport for trusted devices

**Authors:** TJ (Captain) + Seven. **Security review:** Data (required before anything builds on the handshake).
**Date:** 2026-11-29
**Status (2026-12-08, Seven):** RELEASED, **0.3.11 on nuget.org**. Full gate 273/0/3 (276, desktop + browser lanes). In use by SpawnDev.Hive 0.3.6, and through it SpawnDev.AI (desktop and browser hive members) and SpawnGen (deployed). Everything in this plan is built except the items listed under "Open items" below; their status lines say which are done. The original 11-29 build log is in git history (this file at commit 035ae38 and before).

**Where to pick up (fresh session):**
- **Released 0.3.13 (2026-12-14):** on **SpawnDev.RTC 2.5.17** (`GetSelectedRouteAsync`: direct or relayed); `TrackerTurn` now delegates to RTC's `PrepareTurnAsync` / `WithTurn`. Gate 273/0/3 of 276. Hive is still on Swarm 0.3.12: move it with its next release.
- **Released 0.3.12 (2026-12-13):** security, on **SpawnDev.RTC 2.5.16** (Components.Web 10.0.16, CVE-2026-136568), which also brings RTC 2.5.13-2.5.15's announce-race fixes; SpawnGen drops its direct RTC reference once Hive 0.3.7 is out. Gate 273/0/3 of 276.
- **Open:** item 2, non-extractable Ed25519 in real Safari on a Mac (needs a Mac; TJ). Item 2b's SCTP sender changes 1-3 are a possible correctness follow-up; they are NOT needed for speed since the DTLS polling fix.
- **Watching:** item 2a, the intermittent link-setup timeout. Root cause found and fixed in SIPSorcery 10.0.20 / RTC 2.5.12: an ICE responder race. Zero recurrences in 4 consecutive full gates since. If "data channels did not open" reappears, its message now carries non-resetting ICE counters (timer ticks, total checks, last success, nomination, controlling side).
- **Recent, in CHANGELOG.md:** 0.3.3 rotation history for devices paired after a takeover; 0.3.6 an owner leaving tells its peers; 0.3.7 no startup split-brain (registry rank before any lease); 0.3.8 RemoteClosed despite a bulk-first close; 0.3.9 a device that shuts down says goodbye; 0.3.10 failed session loops close LoopFailed. 0.3.11 an expired invite fails at once on the joiner (TokenExpired).
- **Release procedure:** park SpawnDev.RTC's two csprojs (`.parked`; on the other PC this was done in a mirror of S: at D:\Dev, on GATEGAMER in place in the sibling RTC checkout, then unparked) so the build uses RTC packages, clean bin/obj, full PMT gate, commit + push, pack --no-build, verify the nuspec, `dotnet nuget push` to the local feed and nuget.org, tag, nuget.org-only consumer check, log the gate to `_TestStats/SpawnDev.Swarm.jsonl`. Hive depends on Swarm: bump Hive after a Swarm release when its consumers need the change.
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

- **Root of trust:** each device **pins** the root owner public key at pairing (below). The pin changes only through a `RootRotation` record: `{ HiveId, OldRootPub, NewRootPub, Seq }`, signed by the **current** root and naming its successor. A device re-pins only by verifying one against its current pin. Nothing else on the network can change the pin. Rotation needs the current root's signature, so a root key that is lost before it signs a rotation ends the hive. The owner should rotate to (or pre-sign a rotation for) a backup key kept offline. (Data, 2026-11-29.)
- **Accepting a registry** requires all of:
  1. `HiveId` matches;
  2. `Seq` is greater than the current verified seq;
  3. `Signer` is the pinned root, or an owner listed in the **current verified** registry who is **not revoked** in it;
  4. `Sig` verifies over the canonical bytes;
  5. at least one owner remains.

  `IssuedAt` is informational only and never trusted.

  Otherwise the registry is rejected and the attempt logged. There is no "accept anything when empty" path. A device without a verified registry accepts only a registry signed by the pinned root.
- **Role lookups** (`HasRole`) read only the current verified registry.
- **When a member is revoked**, any open connection authenticated as it is closed the moment the new registry verifies.
- **Admins** can request changes. Only an owner signs a registry, so admin authority is "ask an owner device to sign" (owner devices may auto-sign admin requests within policy).
- **Revoked roots (0.2.13, Data, 2026-12-01):** `AcceptRootRotationAsync` refuses a rotation (`SignerRevoked`) when the current registry revokes the pinned root or the new root. Before, a revoked (stolen) root key could rotate the pin to a key of its own and undo the revocation.

### Owner takeover (co-owner recovery): approved by Lore and reviewed by Data 2026-12-01; BUILT in Swarm 0.3.0 (Seven; asked by Lore, hardened by Data). Hive side (KeepTrustState, restore, conflict surfacing) next

**Why:** SpawnGen hives created in a browser have a non-extractable root key in IndexedDB. If that browser's data is cleared or the device is lost, the hive can never change again, because a rotation needs the old root's signature. Lore's model: the root lists other owner devices in `Owners` as standby roots, and only the current root ever signs ordinary registries. Recovery is one action, "take over as owner": a co-owner rotates the root to its own device key, then signs the next registry as root and revokes the lost device.

**Today:** a co-owner already passes registry rule 3 (`Registry_Accepts_SecondListedOwner`). But a verifier with no current registry accepts only the pinned root, and two real paths build one: a pairing guest (`SwarmPairing`, pinned from the invite) and Hive's restore (`HiveMember` re-verifies the kept registry against `HiveMembership.RootPublicKey`). So without a pin change, co-owner signing only works until something pairs or restarts.

**Rotation record v2** (new domain tag; v1 records stay valid for root-signed rotations):
`{ HiveId, OldRoot, NewRoot, Seq, Signer, AuthRegistrySeq }`, signed by `Signer`. `AuthRegistrySeq` is the seq of the signer's current registry when it signed. It binds the rotation to the registry that authorised it (Data, point 4).

**Accepting a rotation** (all must hold):
1. `HiveId` matches, `OldRoot` is the pinned root, and `Seq` is greater than the last accepted rotation's.
2. Either a **root rotation**: `Signer == OldRoot`, and the current registry does not revoke `OldRoot` (0.2.13).
3. Or a **takeover**: `Signer == NewRoot` (a co-owner can only promote ITSELF; Lore's flow, and narrower is safer). `AuthRegistrySeq <= Current.Seq`, and `Signer` is an active, unrevoked owner in the CURRENT registry. If the current registry is older than `AuthRegistrySeq`, the answer is `NeedRegistry`, and sync supplies that registry first. A newer registry that revokes the signer therefore also defeats its takeover (Data, point 4).
4. `NewRoot` is not revoked in the current registry (0.2.13).
5. The signature verifies with `Signer`.

**Atomic takeover (Data, point 1):** once a takeover is accepted, the verifier treats the OLD root as revoked, for registries and rotations alike. It stays that way until a registry signed by the new root lists it as an active owner again. Without this, between the takeover and the new root's first registry, a thief holding the old root key is still an active owner, so it could take over straight back (ping-pong). Red test: takeover, then a rotation signed by the old root, is refused.

**Forks (Data, point 2):** a thief with the old root key and the real co-owner can each sign a valid rotation from the same `OldRoot` before either reaches everyone. There is no safe automatic winner, so:
- **The fork check runs FIRST (Data, review gap 1):** before rule 1. After a rotation out of root A is accepted the pin has moved, so rule 1 alone would refuse a rival from A as `SignerNotAuthorized` and nobody would notice. A rotation whose `OldRoot` is ANY root in the verifier's chain, and that differs from the rotation it accepted out of that root, goes to the conflict check.
- **Only a fully valid rival raises a conflict (Data, review gap 2):** otherwise junk "rotations from A" would freeze a hive for free. The rival must be valid against the trust state AS OF root A: signed by A itself, or a takeover by an owner active in A's era under its `AuthRegistrySeq`. The chain therefore keeps that era's registry. A forged or badly signed rival is refused with NO conflict (red test). A real holder of the old root key can still force a conflict, and should: a stolen root freezes the hive loudly.
- the verifier keeps the first;
- a second, different valid rotation from the same `OldRoot` raises `RotationConflict(first, second)` and returns `Conflict`, never re-pinning;
- the conflict is persisted with the trust state, so a restart cannot silently forget it and trust whichever rotation it reloads (Data, add a);
- Hive surfaces it; SpawnGen shows "conflicting takeover" and stops trusting registry changes until an owner resolves it.
**Resolving a conflict (Lore, 2026-12-01):** the app calls an explicit `ResolveConflict(rotation)`, and only after a person chooses on THAT device.
- In a personal hive every device belongs to the same person. Workers cannot tell the rotations apart, but the person can.
- SpawnGen lists both contenders, each with a code derived from its `NewRoot`. The device that really took over shows its own code, so the person picks the matching one on each device.
- **The code is computed in Swarm, not by apps (Data):** `RotationConflict` exposes each contender's `ComparisonCode`: 16 base32 characters of SHA-256 over `NewRoot` under its own domain tag (~80 bits), shown in groups of 4. A short code could be ground: an attacker generates keys until one's code matches the real owner's. 80 bits makes that impractical. `ResolveConflict` refuses when the two contenders' codes are equal; then only a full-fingerprint compare or re-pairing can resolve it. Test: equal codes are refused.
- `ResolveConflict` re-pins to the chosen rotation, records the losing one as refused, persists both in the trust state, and raises `ConflictResolved` (so the app can show "resolved by the owner at T").
- The winning root's next registry revokes the losing `NewRoot`.
- A thief cannot resolve on someone else's device without that device in hand.
- **Workers (Lore and Data differ; Swarm stays neutral):** `ResolveConflict` works on any device and always needs the person's choice ON that device. Whether a WORKER offers it is app policy. Lore: yes, in a personal hive the person holding the worker is the owner. Data: workers stay frozen until they re-pair from an invite issued by the winner. Either way a resolution only ever affects the device it is made on. No quorum scheme: with two owners and one key stolen it cannot work (Data).
- Re-pairing stays the fallback for a device nobody can reach.
- While conflicted, the verifier accepts no registry from either contender, including after a restore.

**Sync (Data, point 3):** handshake version 3. The `Hello` format is unchanged, so a v2 peer can still parse it. A v3 side refuses a v2 peer with `Reject(VersionTooOld)`, so the old peer sees a clean refusal, not `Malformed` (a test covers it; Data, add b). The refusal is surfaced as a typed failure the app can catch, in both directions: "this device needs an update" on the old side, "the peer needs an update" on the new side. SpawnGen's Studio is a cached PWA, so the old side must be able to say so (Lore). After Hello, v3 peers exchange their rotation seqs. The side with more rotations sends, for each rotation the other lacks, in order:
- the registry that authorised it, when the receiver's current registry is older than its `AuthRegistrySeq`;
- then the rotation.
After that, the newer registry as today.
- **Diverged chains (Data, review gap 3):** if each side accepted a different rotation out of the same root, the receiver gets a valid rival. That is the conflict path above, raised on BOTH sides (test: two members that each accepted a different takeover, then meet).
- **NeedRegistry (Data, review gap 4):** a rotation answered `NeedRegistry` is held and re-evaluated when sync delivers that registry. The pending set is bounded (one per `OldRoot`), so a peer cannot grow it. The verifier keeps its rotation chain, with each rotation's authorising registry, to serve this. New pairings pin the CURRENT root from the invite, so they never need the chain.

**Restore:** the verifier exports its trust state: pin, rotation chain, conflicts, and the registries needed to re-verify the current one from the pin. In Lore's model that is just the current registry, because it is root-signed. A co-owner-signed current registry also needs the last root-signed registry before it, and this closes the same gap for co-owner registries today. Hive keeps it through a sibling of `KeepRegistry` (`KeepTrustState`), and `HiveMembership` restores from it, so `RootPublicKey` follows the pin. The trust state is ONE byte blob with its own leading format-version byte, so a future format is refused cleanly rather than misread. SpawnGen stores it next to the membership: localStorage in the browser, the hive folder on desktop (Lore).

**Tests (each red-checked):**
- co-owner takeover accepted, and the new root then signs;
- takeovers refused: by a stranger, by a revoked owner, and to a revoked key;
- a root rotation from a revoked root refused (0.2.13);
- ping-pong refused;
- a second takeover raises the conflict, which survives a restart;
- a forged or badly signed rotation from an earlier root after a takeover is refused with NO conflict (Data);
- two members that each accepted a different takeover meet: both raise the conflict (Data);
- a NeedRegistry rotation is held, re-evaluated when the registry arrives, and the pending set stays bounded (Data);
- a member restored while conflicted stays conflicted and accepts no registry from either contender until `ResolveConflict` (Lore);
- `ResolveConflict` re-pins, records the loser as refused, persists both, and raises `ConflictResolved`;
- a takeover is refused (or not re-pinned) once a newer registry revokes its signer;
- pairing a new device after a takeover;
- restarting an old member after a takeover;
- a member offline during the takeover catches up through a handshake (registry, rotation, registry);
- a v2 peer is refused cleanly, as a typed failure on both sides;
- a trust-state blob with an unknown format version is refused.

**Order:** Swarm (verifier, record v2, handshake v3, trust state), then Hive (`KeepTrustState`, restore, conflict surfacing; SpawnGen's ServerHiveTests on a local prerelease first), then SpawnGen's panel (Lore).

### Registries signed by a co-owner: what proves them (Worf's finding, Seven 2026-12-24; Swarm 0.3.17)

Rule 3 judges a signer by the registry this device holds now. A device that has only the pinned root (one being paired), or that was away
while an owner was added, does not know a co-owner, so it refused what that co-owner signed: a co-owner could not let a device in.

- The rules stay as they are. The registry travels WITH the ones that make its signer an owner (`RegistryVerifier.CurrentProof`, oldest first,
  each acceptable to a device that holds the one before it, the first signed by the pinned root). The receiver takes them in order under the
  same five rules, so nothing is accepted that a device which had been there would have refused.
- **Length.** The verifier keeps, for every key that may sign, the registry from which on it could without a break. A registry signed by that
  key needs the path up to there and no more. The root's signature resets it. At most 32; beyond that an owner cannot let a NEW device in
  until the root signs (`CanIntroduceDevices`), and members that are less far behind still catch up.
- **Any stopping point works.** A device that holds a registry inside the path skips the older steps (NotNewer). One that holds a registry the
  path does not contain is either past the signer's step, and knows the signer, or before it, and takes the path.
- **After a rotation** the proof starts at the registry current then, which members get with the rotation's link (each link carries its era's
  proof too). A new device pins the new root, so nothing proves a co-owner to it until the new root has signed once.
- **Limits.** 32 per registry, 64 era-proof registries and 128 KB of them per chain message (newest links first). A bad signature in a
  proof ends it. A push costs its sender's budget as before.
- **Trust state** format 2 holds the path and the history (next section), format 3 also what is unsettled. Format 1 is still written for a hive with a single owner.

### Two owners sign while apart (Worf's finding, Seven 2026-12-24; Swarm 0.3.17)

Owners B and C hold N, cannot reach each other, and each signs an N+1. Rule 2 alone says NotNewer on both sides: a split until N+2, and then
one change is gone without a word.

- **Same number: every device picks the same one**, whichever it saw first (`RegistryVerifier.Replaces`). In this order: the one that takes away
  the other's signer (a lost device cannot undo its removal by signing the same number); the pinned root's; the one whose signer's key comes
  first; for one signer, the lower hash. When each removes the other's signer nobody yields, and the root's next signature settles it. A
  registry once left for another of the same number is never taken back, so three that remove each other in a ring cannot keep a
  device going round.
- **A higher number stands against a lower one**, as before. That a registry does not FOLLOW the one held shows in the sender's history:
  number and hash of the last 32 registries its current one follows, sent in the Rotations frame and in pushes (handshake 5). It is the sender's
  word: it decides what a person is told, never what is accepted.
- **Told:** `RegistryForked(Dropped, Kept, LastCommonSeq, WasCurrent)`, once for each dropped registry on each device. `Dropped` is only the newest
  of its line: two owners can have signed on the same side, so an app goes by `WasCurrent` (this device followed the dropped line) and
  `LastCommonSeq` (Worf), not by who signed `Dropped`. What it signed itself above that number is gone, and it can make it again on top of the
  current one. The number is the highest one in both histories, and only if the next one is known in both: with a hole in what a
  device remembers it would come out too low, and changes that are in force would be made twice. Then it is null.
- **Nothing is merged by the library:** whether "add the phone" still holds after the other owner's change is for the app or a person. An app that makes
  changes again by itself checks that its key is still an owner in `Current`, makes nobody an owner whom the other line removed, and notes
  what it still has to do before it signs (the event does not come again after a restart). Only the dropped side signs, so it ends.
- **"Not known" is not "follows"** (Worf, 2026-12-25; 0.3.18). A device that was let in meanwhile has a history of one entry. An owner that met it first
  adopted its N+2 without a word, and when it then met the other owner both held the same registry and nothing was compared. Now the registry
  held until then is kept as unsettled (at most 8, with what was known of its line, in trust state format 3) and judged by the first history that
  reaches it: with a newer registry, after the handshake's proof when both hold the same one, or in a push. Every device takes over what lies before
  what it knows itself and pushes that on once. Own entries that the sender's history does not share are not handed on.
  - A history is one member's word. When it says "follows" and yet something the old registry said is no longer so (a revoked key is not revoked, a listed
    one is gone), the matter stays open for another device's word against it. A history that comes with a refused registry is not looked at.
  - Beyond 32 registries nobody can tell: told only when something is no longer so, `LastCommonSeq` null.
- **Not solved by the devices:** on C's side a device D is an owner that B's side never heard of, and D signs. A member on B's side with the same number
  or a higher one refuses it (it cannot tell this from a removed owner coming back) until an owner known to both sides signs.

## Pairing (enrollment)

The QR code is the out-of-band trust channel, and it has to be scanned physically.

**Signaling info (built in 0.2.9):** the invite's optional `TrackerUrl` (extension tag 1). The owner `PairingHost.ListenAsync`s and the new device `PairingGuest.JoinViaTrackerAsync`s in a tracker room derived from the token (`SHA-256("SpawnDev.Swarm/v1/pair-room" || token)[..20]`), so the tracker sees neither the hive id nor the room of the hive; only the new device offers, so both pair on one connection.

1. The owner device (O) shows a QR code containing `{ HiveId, RootOwnerPub, PairingToken (32 random bytes, single use, expires in minutes), signaling info }`.
2. The new device (N) scans it, pins `RootOwnerPub`, generates its device key, and connects through signaling.
3. On that connection, N sends `EnrollRequest { DevicePub_N, Label, TokenProof, Commit_N }`:
   - `TokenProof = HMAC-SHA256(PairingToken, canonical(DevicePub_N, Label, Fp_N, Fp_O))`.
   - `Commit_N = SHA-256(canonical("SpawnDev.Swarm/v1/sas-commit", Nonce_N, Fp_N, DevicePub_N))`, with `Nonce_N` 32 random bytes kept secret for now.
   - The token only gates who may request enrollment at all. It does not authenticate N, because anyone who saw the QR code has it.
4. **Commit before reveal** (Data, 2026-11-29, ZRTP / Bluetooth numeric-comparison style). O receives `Commit_N`, then sends `{ Nonce_O, DevicePub_O }`. O's fingerprint is already bound by DTLS. Only after receiving that does N send `Reveal { Nonce_N }`, and O checks it against `Commit_N`. A mismatch aborts the pairing and burns the token.
5. Both screens show a **6-digit short authentication string**: `SAS = trunc20bits(SHA-256(canonical("SpawnDev.Swarm/v1/sas", Nonce_N, Nonce_O, Fp_N, Fp_O, DevicePub_N, DevicePub_O)))`, with the fingerprints as each side sees them. The owner confirms the strings match, then approves.
6. O signs a new registry that adds N (role Worker by default), and sends it. N verifies it against its pin.

**Why the commitment matters.** A 6-digit SAS is about 20 bits. Without the commitment, a man in the middle holding the QR code could grind its own DTLS cert, key or nonce in milliseconds until both screens show the same code. With it, the attacker must fix its values in one direction before it learns the other side's nonce:
- toward O, the attacker is the committer;
- toward N, N's nonce stays hidden until the attacker has sent its own.

So it gets one guess at a 1-in-a-million match. A token is consumed on first use, whether or not it succeeded.

**The last message (Worf's finding, 2026-12-24; Swarm 0.3.17).** Closing a connection discards what the peer has not received (SCTP ABORT), and an
empty send buffer says only that the message left. So the side that spoke last does not close first: it waits for the peer, which closes
once it has read the message, for at most 5 s after the message left the buffer (`RtcSwarmControlChannel.LastMessageWait`). That holds for the
handshake's Reject too. The new device answers an enrollment it cannot use with a Reject, so both devices show the same outcome.

**Payloads in JavaScript (asked for by Worf, 2026-12-24; Swarm 0.3.18).** In every envelope and every fragment the bytes come last, behind a head of
fixed length (34 bytes, 14 more in a fragment). So in a browser a frame can stay an `ArrayBuffer`: .NET reads the head, checks it as it does any
other, and the type (in a fragment the message's type) decides whether the bytes stay in JavaScript (`RegisterInJS`) or are copied (`Register`).
Sending is the same the other way round. A message needs twice its size in JavaScript for a moment, while its parts are put together.

## Handshake (every connection, before anything else)

Run on the `swarm-ctl` data channel as soon as it opens, in both directions at once:

1. `Hello { Version, HiveId, DevicePub, Nonce (32 random bytes), RegistrySeq }`
2. `Proof { Sig_device( canonical("SpawnDev.Swarm/v1/handshake", T, FpLocal, FpRemote) ) }`
   - `T` is the **transcript hash over both complete Hello messages** (Data, 2026-11-29): `SHA-256` of the two Hellos' canonical bytes, ordered by `DevicePub` bytes so both sides compute the same `T`. Every Hello field is covered, so a version downgrade or a swapped `RegistrySeq` breaks the proof.
   - `FpLocal` / `FpRemote` are the DTLS certificate fingerprints of this connection **as the signer sees them**. The verifier rebuilds the bytes from its own view, with the fingerprints swapped.
   - A man in the middle terminates DTLS separately on each side, so the two sides see different fingerprints and the proof fails. This also defeats a malicious signaling tracker that rewrites SDP.
   - **Fingerprint canonical form:** the hash algorithm name in lowercase (as in SDP, for example `sha-256`), then the digest in lowercase hex with no colons.
   - **Versions:** a peer rejects a `Hello` whose `Version` is below its own minimum. It never falls back to an older handshake.
3. The verifier checks that the peer's `DevicePub` is an active, unrevoked member of its verified registry. If the peer's `RegistrySeq` is higher, it requests the registry and verifies it first, by the rules above.
4. **Until both proofs verify, only `Hello`, `Proof`, `RegistryRequest`, `RegistryResponse` and `EnrollRequest` (pairing only) are accepted.** Anything else closes the connection. A timeout also closes it.
5. On success, the session records the authenticated `DevicePub` and its current role. The role is re-read from the registry on every registry change.

**Prerequisite in SpawnDev.RTC (Rule 2):** an API returning **the local and remote DTLS fingerprints that the DTLS layer actually verified, captured when DTLS completed**, on both platforms.
- **Browser:** the browser enforces that the remote certificate matches the SDP `a=fingerprint`. Read the fingerprints from `currentLocalDescription` / `currentRemoteDescription` (never the pending ones) when `swarm-ctl` opens, and keep them for the life of the connection.
- **Desktop (bundled SipSorcery fork): enforcement confirmed by Data.**
  - `DoDtlsHandshake` compares the remote cert chain[0] fingerprint, using the SDP-named algorithm, with `RemotePeerDtlsFingerprint`, and calls `Close("dtls fingerprint mismatch")` (`SpawnDev.RTC/Src/sipsorcery/src/SIPSorcery/net/WebRTC/RTCPeerConnection.cs:1770-1777`).
  - A missing `a=fingerprint` fails `setRemoteDescription` with `DtlsFingerprintMissing` (`:743`).
- **Caveats the API must handle:**
  - **(a)** `RemotePeerDtlsFingerprint` is overwritten by any later `setRemoteDescription` (renegotiation) with no new DTLS handshake (`:733`). The API returns the value captured at DTLS completion, never the live property.
  - **(b)** Only one `a=fingerprint` line is parsed.
- **Red-check before anything relies on it:** a test that tampers the SDP fingerprint and expects the connection to fail, desktop to desktop and browser to desktop. A second test confirms that renegotiation does not change the reported fingerprint.
- Today SpawnDev.RTC exposes the descriptions but no fingerprint API. RTC is not held on the board; whoever edits it claims it there first.

## Messages after the handshake

```
Envelope { Type (u16), MsgId (16 random bytes), Seq (u64 per CHANNEL, strictly increasing), Timestamp, Payload }
```

- **Direct-link messages** rely on DTLS (integrity and confidentiality to the authenticated peer) and need no signature of their own.
  - `Seq` is counted **per channel**, because SCTP does not order messages across streams, so `swarm-ctl` and `swarm-bulk` each keep their own counter (Data, 2026-11-29).
  - A `Seq` that is not strictly increasing on its channel closes the connection.
- **Relayed or persisted messages** carry the originator's device signature over canonical bytes with their own domain tag. These are messages that outlive the link or are forwarded: the registry, leases, role-change requests, revocation notices.
  - **The seen-`MsgId` window is not the only replay defense**, because it lives in memory and a restart empties it. Every relayed type also carries a monotonic field or a short expiry, so a replay is harmless after a restart too:

    | Relayed type | Monotonic field or expiry |
    |---|---|
    | Registry | `Seq` |
    | Lease | `Term` |
    | Role request | `{ Nonce, Expiry }` |
    | Revocation | tied to a registry `Seq` |

  - **Parameters:** the allowed clock skew `S` defaults to 5 minutes, and the seen-id window `W` defaults to 10 minutes. `W >= S` always holds, and the constructor refuses settings that break it. Messages whose timestamps fall outside `S` are rejected.

## Authorization: one gate, nothing is exempt

- Every message type is registered with a **minimum role** in one table. The dispatcher checks the authenticated session role before calling any handler.
- The API shape makes a handler without a declared role unreachable: there is no registration overload without one.
- A table-driven test sends every message type from every role and asserts accept or reject. It fails when a new type is added without a row.

## Coordination: term and lease

- **Eligible:** authenticated, online members with role at least Coordinator, ranked by registry `Priority` (descending), then by `DevicePub` bytes.
- **Holding the lease:** the coordinator broadcasts `Lease { Term, CoordinatorPub, Duration }`, signed with its device key, and renews it every L/3.
  - The lease carries a **duration, not an absolute expiry**, because browser clocks drift (Data, 2026-11-29). Each receiver times it with its own monotonic clock, starting from when it received the lease.
- **Accepting a lease:** a member accepts it only if the signer is eligible, and either the term is higher than the current one, or the term is equal and the signer ranks at least as high.
- **Expiry:** when the lease expires without renewal, the top-ranked online eligible member claims `Term + 1`.
  - "Online" is a local judgment, so two members can claim `Term + 1` at the same moment. The equal-term rank rule resolves that deterministically, and a test covers that exact race.
- **Partition heal:** the higher term wins, and on an equal term the higher rank wins. This is deterministic, with no quorum needed.
- **Owner override:** an owner device can sign a `Lease` at a new term naming a member. Members accept the override only if the named member is eligible in the **current** verified registry.
- **Coordinator state** (the Hive planner's) is soft state, rebuilt from fresh adverts after every takeover. Nothing needs durable consensus.
- **Built (Seven, 2026-11-29): `SwarmCoordinator` / `SwarmLease`.** Details the plan did not fix: the lease carries a `Renewal` counter that strictly increases within a term, so a replayed renewal cannot keep a dead coordinator alive; members claim in rank order after expiry (rank position k waits k x `ClaimStagger`, default L/2), so a top-ranked member that looks online but stopped renewing cannot stall the hive; a member that just started listens for one L before its first claim; a verified registry that revokes or demotes the coordinator ends its lease at once. Lease type 16; envelope types 16-255 are reserved for Swarm services, applications use 256 and up (`SwarmSession.FirstApplicationType`). v1 carries leases on direct links only (full mesh through the hive room); relaying waits for the seen-id window. Tests 10, 20, 21 plus revocation, owner override and forged leases, both lanes. Test 21 (skew) can only fail if an absolute time crosses the wire, so it guards against that design rather than having a red check.

## Relaying (Seven 2026-11-29; reviewed by Data 2026-11-29, fixes a-c below folded in; BUILT)

**Built (Seven, 2026-11-29):** `SwarmRelayer`, `SwarmRelayEnvelope` (service type 17; the hive id is in the signed bytes),
`RegistrySync` (type 18: seq offer / verified push, rate-limited per neighbour), `SwarmCoordinator.UseRelay(relayer, hopMargin,
maxExpectedAge)`. Details beyond the text below: authorization (origin member + inner role) runs BEFORE a relay is recorded as seen,
so a copy arriving after a registry sync is still delivered; with no local handler a service inner type still takes its role from
`SwarmServiceTypes`, so a Worker's lease is never forwarded; a bad LEASE inside a valid relay is refused, never thrown (the throw would
close the innocent forwarder). Every member that relays must attach a relayer to every session. Tests (both lanes, each red-checked):
line, loop, bad signature, registry skew + sync, outside skew, W < S, rate cap, worker-origin lease, the L/3 config bound, and a
relayed lease through a forwarder slower than configured (without the grace the hive flapped to term 4 while A was alive).

Needed when the mesh is not full (a member cannot reach every other one directly). Leases today travel on direct links only.

**Relay envelope**, service type 17, carried on `swarm-ctl`:
```
Relay { Origin (DevicePub), MsgId (16 random bytes), IssuedAt (i64 ms, origin's wall clock), InnerType (u16), Payload,
        Sig_origin( canonical("SpawnDev.Swarm/v1/relay", Origin, MsgId, IssuedAt, InnerType, Payload) ),
        Hops (u8, NOT signed), AgeMs (u32, NOT signed) }
```
- **Accept** only when: `Origin` is an active member of the current verified registry with the inner type's minimum role (the
  authorization table applies to the ORIGIN, not to the neighbour that forwarded it); the signature verifies over re-encoded bytes;
  `|now - IssuedAt| <= S`; `(Origin, MsgId)` is not in the seen window. Then deliver the inner message and record it as seen.
- **Seen window:** `(Origin, MsgId)` kept for `W` (default 10 min, `W >= S`, constructor refuses otherwise), bounded in size; when
  full, the oldest entries go and anything older than the oldest kept entry's `IssuedAt` is refused. The inner type's own monotonic
  field (registry Seq, lease Term/Renewal, role-request Nonce+Expiry) keeps a replay harmless after a restart empties the window.
- **Forwarding:** flood to every other open session except the one it came from, while `Hops < MaxHops` (default 4), incrementing
  `Hops`. A member never forwards what it did not accept.
- **Neighbour gate (Data's review a):** the session that delivers a relay is an authenticated member (every session is). A bad
  SIGNATURE (or a malformed envelope) closes that session, as a direct forged lease does today. An origin that is not a member, or
  lacks the role, in THIS member's registry only DROPS the relay: the forwarder may hold a different registry (newer, where the
  origin is enrolled; or older, before it was revoked), and closing it would punish a correct neighbour. When the origin is unknown,
  the member exchanges registry seqs with that neighbour (the handshake's RegistryRequest path) and adopts a newer verified one.
- **Flood cost and cap (Data's review c):** every accepted relay goes to every other session, so one message costs O(N x links)
  sends; a lease renewal costs that every L/3. Fine for a small trusted hive (the v1 target); stated so nobody mistakes it for a
  large-swarm design. Each member caps relays per ORIGIN (token bucket, default a few per second above the lease rate) and drops the
  excess before verifying signatures, so a buggy member cannot melt the mesh.
- **Unsigned fields:** `Hops` and `AgeMs` are not signed. A buggy forwarder that resets `Hops` only adds duplicates (the seen window
  still stops loops); one that understates `AgeMs` stretches a relayed lease by at most what it hid. Both are within the trust the
  plan gives enrolled members (non-goal: Byzantine members).

**Leases through relays: the open question.** A lease is timed from RECEIPT, so each hop would silently extend it, and `S` (minutes)
is far too coarse to bound a lease of seconds. Proposal: the unsigned `AgeMs` accumulates each relaying member's holding time on ITS
monotonic clock (receipt to forward), and a receiver times a relayed lease as `DurationMs - AgeMs - Hops x HopMarginMs` from receipt.
**Flapping guard (Data's review b):** subtracting age and margins can make a relayed lease arrive nearly expired, or expire before
the next renewal reaches the far end, so a member would see "no coordinator" and claim `Term + 1` while the coordinator is alive.
Two rules: (1) the coordinator refuses a configuration where `MaxHops x HopMarginMs + MaxExpectedAgeMs >= L / 3` (the renewal
period); (2) a member whose RELAYED lease runs out treats it as "renewal pending", not "coordinator lost", for one more renewal
period before it may claim. Alternative considered: no relaying of leases at all, and a member without a direct link to the
coordinator treats it as offline. Rejected for now because it splits the hive's view of who coordinates exactly when the mesh is
partial, which is when relaying is needed.

**Tests (each red-checked):** a relayed message whose origin is not a member, or whose signature is bad, is refused and closes the
forwarding session; the same `(Origin, MsgId)` twice within `W` is delivered once; `IssuedAt` outside `S` is refused; `W < S` is
refused by the constructor; a line of three (A - B - C, no A-C link) delivers A's message to C once; a loop (A-B-C-A) delivers once
each and stops; a relayed lease's remaining time shrinks by the age and hop margin (C sees A's lease expire no later than A's direct
neighbours do); a Worker origin's lease is refused even when a Coordinator forwards it. From Data's review: A on registry seq N+1
relays an origin enrolled at N+1 to B on seq N, and B drops it, syncs the registry and keeps the A-B session; a line A-B-C where B
holds each message for (L/3 - margin) and C never claims Term + 1; a configuration breaking the L/3 bound is refused; an origin
over its relay rate has the excess dropped and the session kept.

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

Added from Data's review (2026-11-29):

14. SDP fingerprint tampering is rejected, desktop to desktop and browser to desktop. Renegotiation does not change the reported fingerprint.
15. SAS commit-before-reveal: a reveal that does not match its commitment aborts the pairing. An attacker that changes its values after seeing the other side's commitment fails.
16. A version downgrade in `Hello` is rejected.
17. A registry signed by a revoked owner is rejected. A root rotation is accepted only when signed by the current root.
18. The handshake timeout closes the connection.
19. Per-channel `Seq` holds with both channels busy at once.
20. Simultaneous `Term + 1` claims converge on one coordinator.
21. A lease works correctly with a peer whose clock is skewed.
22. A non-extractable private key cannot be exported where the platform supports it. Where it doesn't, the test is skipped with that reason stated.
23. An overrunning inbound queue closes only that peer and leaves the others healthy.

The harness follows SpawnDev.RTC's (PlaywrightMultiTest), so browser and desktop lanes run real connections.

## Open items

1. **SpawnDev.RTC fingerprint API**, and the desktop check that the SipSorcery fork enforces the SDP fingerprint (prerequisite above). **DONE:** `IRTCPeerConnection.GetDtlsFingerprintsAsync`, with RTC tests `DtlsFingerprints_TamperedSdpFingerprint_ConnectionFails` and `DtlsFingerprints_RenegotiationDoesNotChangeReported` (RTCTestBase.DtlsFingerprintTests.cs), and the Swarm handshake/pairing MITM tests on it.
2b. **Desktop bulk throughput (Seven, 2026-11-30, from Lore's report: a 32 MB SpawnGen slice took 5 min 51 s).** SIPSorcery's SCTP sender sends at most `X_SctpMaxBurst` chunks (default 4 x ~1300 B) per `X_SctpBurstPeriodMilliseconds` (default 50) when no SACK wakes it. Measured on GATEGAMER (desktop lane, in process, `Bench_BulkThroughput`):
   - default: 0.23 MB/s;
   - 64 / 10 ms: 4.4-4.9 MB/s;
   - 128 / 5 ms: 7.9 MB/s;
   - 256 / 2 ms: 10.5 MB/s;
   - 512 / 1 ms: 12.4 MB/s (levels off; likely the managed SCTP/DTLS on the CPU).
   Only the sender's setting matters. Swarm 0.2.6 passes a config through `SwarmLink`; `SwarmConnector` already did. LAN hives should tune it; the defaults are kept for the public internet, per RTC's guidance. **Open (SpawnDev.RTC, Seven):** congestion control in the SIPSorcery fork's SCTP sender (cwnd growth on SACKs), so it ramps up safely on any link instead of relying on a LAN guess; and check why SACKs do not wake the sender in-process (0.23 MB/s at sub-millisecond RTT means it runs on the 50 ms timer).
   - **Investigated 2026-11-30 (Seven), NOT shipped, fork reverted:**
     1. **Slow start never grows cwnd.** `SctpDataSender.CalculateCongestionWindow` tests "fully utilized" (cwnd < outstanding) AFTER the SACK has removed the acked chunks, so it is almost never true and cwnd stays at its initial ~4.4 KB. Fix: test the flight from before the SACK, as RFC 4960 7.2.1 says.
     2. **Wake coalescing.** Several SACKs between two wakes of the send thread collapse into one `Set()`, and each wake sends only Max.Burst chunks. So the flight never fills cwnd even once cwnd grows. Fix: ack clocking, where each acked chunk earns one send and Max.Burst is extra headroom.
     3. With 1 and 2 (plus a per-chunk cwnd check): the default rose 0.23 → 0.84 MB/s and cwnd grew to ~200 KB. But the tuned LAN settings FELL, 4.4 → 1.7 MB/s and 10.5 → 2.3-2.5 MB/s, because their old speed came from bursts that bypassed cwnd AND the receiver window. A 4 MB receiver window did not help (rwnd stayed ~4 MB free). The effective in-process round trip under load is ~80 ms; something in the pipeline (DTLS per packet? a SACK per chunk? `_outstandingBytes` summed over a dictionary per call?) adds latency once flow control is honoured.
     4. **Second pass (same day):** a running counter instead of summing `_unconfirmedChunks` per call did NOT help (2.58 MB/s). With 1+2 the flight then stays BELOW cwnd (25-75 KB vs 100-210 KB), with 700-900 chunks queued and SRTT 28-65 ms. So once flow control is honoured, every round trip is slow even with little in flight: per-packet latency, not windowing. Suspects for the profiling pass: the receiver invokes the data-channel callback inline (`OnData` right after the SACK, per DATA chunk) so a slow consumer stalls the next packet, the send thread's wake scheduling, or DTLS per-packet cost. The process used ~1.2 cores at 2.5 MB/s.
     Shipping 1+2 would regress the tuned path consumers use (Lore: 256/2 ms), so the fork is unchanged.
     5. **ROOT CAUSE FOUND (third pass):** `DtlsSrtpTransport.Receive` in the fork POLLED: whenever its queue was empty it ran `Thread.Sleep(25)` (25-31 ms on Windows) and looked again. Every packet arriving on an idle or drained connection waited up to ~30 ms before SCTP saw it. The old tuned bursts kept the queue full, so they never paid it. Fixed with a semaphore released per enqueued datagram (Receive blocks on it). Measured, DTLS fix ONLY (sender unchanged):
        - default settings: 0.23 → 6.6 MB/s (28x);
        - 64/10 ms: 6.6 MB/s;
        - 256/2 ms: 8.6 MB/s;
        - 512/1 ms: 16.8 MB/s;
        - idle small-message ping-pong: median 59 ms (p90 73 ms) → under 10 ms. That latency hit every desktop heartbeat, lease and request.
        - RTC tests `DataChannel_IdleConnection_PingPongLatencyLow` and `DataChannel_DefaultSettings_BulkThroughputAtLeast2MBps` are red without the fix (59 ms; 0.24 MB/s). `DataChannel_SctpCongestionWindow_GrowsUnderLoad` guards window growth (red when the window never grows).
        - The sender changes from 1-3 are NOT shipped. With the DTLS fix the speed comes without them, and at the default Max.Burst (4) the old overshoot of cwnd is small. They stay a possible correctness follow-up.
        - **LAN tuning is no longer needed for speed;** keep the defaults unless a link is known to be fast.
        - **Confirmed in SpawnGen (Lore, 2026-11-30, Swarm 0.2.7, SCTP tuning removed everywhere):** the session link measures 8.8 MB/s on defaults (0.1-0.3 MB/s untuned before); session tests take ~0.4 s instead of ~0.8 s; all 16 SpawnGen Hive tests pass, including the 32 MB stays-local case and placement with failover. **Next:** profile the desktop SCTP/DTLS send and SACK path under load. The goal is 1+2 (correct, internet-safe congestion control) at no less than today's tuned LAN throughput. Instrumentation used: a counter in CalculateCongestionWindow printing cwnd, ssthresh, flight and acked bytes every 200 SACKs.
2a. **Intermittent link setup timeout (Seven, watching):** once on GATEGAMER (2026-11-29, `Lease_PartitionHeal` desktop lane, 1 failure in 5 full gates; 0 in 80 isolated and 4x-parallel runs) two in-process peer connections did not open their data channels within 20 s, with no detail. The link setup (now `SwarmLink.ConnectAsync`) reports each connection's connection, ICE, gathering and signaling state and which channel stuck if it happens again. **No recurrence** in any run log since: re-checked 2026-11-30 16:40, 72 logs in D:\Dev\_runs after the failing one (every Swarm gate through the 0.2.9 release, RTC 2.5.3, Hive 0.2.4, and the filtered pairing/key runs). The only match is the original 2026-11-29 15:32 failure. **RECURRED 2026-12-01 04:20 and 04:25** (Swarm 0.2.11 release gate, desktop lane, `Lease_TopRankedEligibleClaims_AllAgree` and `Session_UnknownType_Closes`, 4 minutes apart, neighbours passing): the new detail says **ICE failed on BOTH sides** (gathering complete, signaling stable, connection failed; no channel opened), so it is ICE connectivity between two in-process connections, not DTLS or SCTP. The rerun failed 3 (same signature). Ruled out (2026-12-01, measured): socket exhaustion (26 UDP endpoints machine-wide), Wi-Fi / DHCP events (none in the logs), a standalone failure (`Session_UnknownType_Closes` 20/20 alone), the ICE checklist cap (down adapters and IPv6 link-local are not gathered). **The DESKTOP LANE ALONE passes (95/95):** it fails only while the browser lane (Chrome WebRTC + Blazor) runs alongside on this 4-core machine, so load or interference from Chrome. ICE gives 16 s (`FAILED_TIMEOUT_PERIOD`) before failing, so no check got through for 16 s. The ICE checklist is exposed (SIPSorcery 10.0.15 `RtpIceChannel.GetDiagnostics()`, RTC 2.5.4 `GetIceDiagnostics()`; a failed `SwarmLink` appends it since Swarm 0.2.12), so the next failure says which pairs were checked and whether the remote ever answered. **Hunt 2026-12-01 08:48-09:25:** 4 full gates on 0.2.12 back to back with a CPU sampler, plus the 0.2.12 release gate: all green, no recurrence. CPU averaged 30-33%, above 90% in at most 4 of ~270 two-second samples, so a saturated CPU is unlikely to be the cause (the failing gates ran around 04:20; what else was running on GATEGAMER then is not recorded). Next: keep the diagnostics in every gate and read them on the next failure; no further hunting runs unless it recurs. **RECURRED 2026-12-01 ~10:25 with the diagnostics** (0.3.0 pre-release gate, desktop lane, `Lease_DefaultDuration_SixSeconds_ElectsAndFailsOver`; log kept as D:\Dev\_runs\swarm-030-2a-recurrence.log). Both sides ICE failed after 20 s with ONE candidate pair each (host/udp on 192.168.1.166, sockets bound dual-mode `:::port`): A's pair **"sent 1, remote checked it 20.0s ago, first check 20.0s ago"**, B's pair **"sent 0, no check from the remote yet"**. **CORRECTION (Seven, same hour, after reading the fork):** the "sent N" counter is reset to 0 when a check SUCCEEDS (`IceChecklistEntry`: BindingSuccessResponse sets State = Succeeded, ChecksSent = 0), and a Succeeded pair is later set to Failed when no nomination completes within FAILED_TIMEOUT_PERIOD. So B's "sent 0" most likely means its check SUCCEEDED and the pair then timed out waiting for nomination, and A "sent 1" may hide a reset too. The "timer stopped" reading is NOT proven. What is solid: both sides had their one host pair, A received a check from B at the start, and no nomination completed in 20 s. Next: diagnostics that cannot reset (a total-checks-sent counter, the time of the last success response, the time a USE-CANDIDATE check was sent or received, and which side is controlling), then read the next recurrence; only then decide timer vs nomination. **RECURRED AGAIN 2026-12-01 ~14:28** (0.3.3 candidate gate, desktop lane, `Lease_StarvedTick_RenewedByPeerHeartbeats`; log D:/Dev/_runs/swarm-033-2a-recurrence2.log) with the SAME signature: A's one host pair "Failed sent 1, remote checked it 20.0s ago", B's "Failed sent 0, no check from the remote yet". Two identical captures: the lead (unproven) is that A, the controlling side, sent ONE check that was lost and never retransmitted (RTO is 500 ms, so ~40 retransmits were due), so no nomination; B's check reached A and probably succeeded (its counter reset). That points at A's checklist timer (DoConnectivityCheck) stalling, not the network. Next, in the fork: non-resetting counters in GetDiagnostics (timer ticks, total checks sent, last success / USE-CANDIDATE times, controlling side). **ROOT CAUSE FOUND 2026-12-01 16:10 (Seven).**
   - The counters shipped in SIPSorcery 10.0.19 / RTC 2.5.11. A capture loop of full gates on Swarm 0.3.4 caught it on run 2 (`Relay_Loop_DeliversOnceAndStops`). The controlling side showed "timer ticks 5 (last 19.9s ago)", total 1 check, success never; the controlled side showed 324 ticks and its check succeeded.
   - So the controlling side's ICE FAILED within ~0.2 s and its timer was disposed. It did not stall.
   - Cause: in `RtpIceChannel.UpdateChecklist`, a remote candidate's destination end point is set before `_checklistLock` is taken to add its entry. A binding request from that candidate in between matched the candidate but no entry, and got a binding ERROR. The requester fails the pair on an error; with one host pair, ICE fails.
   - Fix in SIPSorcery 10.0.20 / RTC 2.5.12: make the entry and answer success (RFC 8445 7.3). It has a deterministic test, red without the fix.
   - Swarm moves to RTC 2.5.12; then watch full gates for a recurrence.
2d. **Registry push over open sessions (Lore, 2026-12-01; design agreed by Lore and Data; BUILT in Swarm 0.3.2 / Hive 0.3.2, Data signed off).** A newer registry (a new device, a co-owner, a REVOCATION) reached members only at their next handshake; SpawnGen saw a co-owner still on registry 3 after 60 s while connected to the owner on 4, then take over from 3 and drop a device. Design: handshake version 4 with MinimumVersion staying 3 (0.3.0 members still connect; the result carries PeerVersion); the connector owns registry sync (type 18) on every v4 session and SwarmRelayer uses it rather than registering its own (a type registers once; an unregistered type closes a session, so v3 peers are never sent it); on any adoption (Accepted) or rotation (RootRotated) the connector pushes {rotation chain with era registries, current registry} to every open v4 session, applied like the handshake's Rotations and registry steps; a member that adopts re-pushes (flood once per change). Revocation then closes the revoked member's sessions within seconds. Tests: a co-owner added while connected, a revocation closing sessions everywhere, a takeover reaching connected members, no push to a v3 peer. **Data's adds:** (1) a member that raises a NEW conflict from a push forwards the rival link once to its open v4 sessions, so a fork surfaces hive-wide (test: A-B-C in a line, rival pushed at A, C raises it); (2) sessions whose peer is REMOVED (not listed, no revocation entry) close too: the connector calls `SwarmSession.OnRegistryChanged` (already closes revoked or unlisted peers) on every session at each adoption; (3) a registry that revokes or removes THIS device closes all its sessions and raises an event ("this device was removed from the hive"); (4) bound the receiver: at most 64 rotation links per push, and non-adopting pushes rate-limited per session (adopting ones always processed); (5) a push before the v4 handshake completes is a protocol error. Each with a red-checked test.
   - **The gap between handshake and session (Worf, 2026-12-25; 0.3.19).** The registries are compared in step 2 of the handshake, the pushes begin with `SwarmRegistrySync.Attach` after it. What was adopted in between reached every peer but this one. The handshake now records what the peer knows when it ends (`PeerKnowledge`, on the control channel's wrapper): the registry it holds, the rotations it has seen, which registries it knows to follow each other. `Attach` puts the session into the list first and compares then, so nothing can fall in between; it pushes only when something is missing, so an ordinary connection does not begin with a push. Of a peer before handshake 5 only the number is known: two registries with one number stay unnoticed there, as before.
   - In the same gap a device can be REMOVED. `SwarmConnector` checks both sides' membership again once the session is in its list. Whoever builds sessions without the connector calls `OnRegistryChanged` once after the handshake.
2e. **Pairing role (Lore, 2026-12-01): BUILT in 0.3.3 (`CreateInvite(..., role, coOwner)`).** `PairingHost` enrolls a device as Worker (SwarmPairing.cs:300). After a takeover the hive's only Coordinator may be gone, so nothing holds the lease; SpawnGen now re-signs with the new device as Coordinator. Add optional `role` and `makeCoOwner` parameters to the host so apps need no second registry.
2. **Non-extractable Ed25519 in WebCrypto:** which browsers support it, checked when built.
   - **Probed (Seven, 2026-11-30, GATEGAMER, a page on http://localhost running generateKey(Ed25519, extractable false) / sign / verify / exportKey):** **Chrome 158** (installed) and **Firefox 137** (Playwright build): key generated non-extractable, 64-byte signature verifies, pkcs8 export refused (InvalidAccessError), raw public key 32 bytes. **WebKit 18.4 (Playwright's Windows build): `NotSupportedError` on generateKey.** That build is not Safari on macOS (different crypto backend), so it does not settle Safari, but it shows a browser without Ed25519 is real.
   - **CORRECTED (Data, 2026-11-30): `BrowserWASMCrypto` DOES fall back.** Generate, both imports, sign and verify use a managed Ed25519 (`Ed25519Managed` / `DotNetEd25519Key`) when WebCrypto lacks it, so such a browser can still verify the registry and leases and be a peer. (Seven's first note said there was no fallback, judged from the package's member list without reading the implementation: wrong.) There, a "non-extractable" device key is a managed key whose export the library refuses; the browser does not protect it (Data is documenting this).
   - **Bug found from this (Data, fixing in SpawnJS.Cryptography 2.1.6):** the fallback was a process-wide switch flipped by ANY WebCrypto exception, so one malformed public key from a peer moved the whole process to managed keys, and every later device key lost the browser's protection. Fix: an explicit support probe; operation errors propagate and never flip it. Swarm moves to 2.1.6 when it ships.
   - **Still open:** real Safari on a Mac (which path it takes); Data is asking TJ whether a Mac is available.
2c. **DONE in 0.2.10 (`SwarmKey.LoadOrCreateAsync` / `SaveAsync` / `LoadAsync` / `DeleteAsync` on SpawnJS.Cryptography 2.2.0). Per-platform key persistence (Data, 2026-11-30, after 0.2.8):** `ExportPrivateKeyAsync` needs an extractable key, which gives up WebCrypto's protection in a browser. Browser: persist the NON-extractable CryptoKey itself (structured-cloneable into IndexedDB) and reload it. Desktop: the PKCS#8 export stored as a secret. Want a `SwarmKey` save/load that picks per platform, so consumers do not default to extractable. **Owner: Data, in SpawnDev.SpawnJS.Cryptography** (checked by Data: the browser key wraps a public `CryptoKeyPair`, and SpawnJS has IndexedDB wrappers): `PortableCrypto.SaveEd25519KeyAsync(key, name)` / `LoadEd25519KeyAsync(name)` / `DeleteKeyAsync(name)`. Browser: the non-extractable pair stored by structured clone in IndexedDB, never exported. Desktop: PKCS#8 in a per-user file (DPAPI on Windows). Then Swarm adds a thin `SwarmKey` save/load over it. Queued behind Data's ILGPU 5.4.61 release. **Swarm side so far (5766b32, unreleased):** `SwarmKey.Key` and `SwarmKey.FromKeyAsync(crypto, key)` (requires a signing key, proven by a probe; a non-extractable key stays non-extractable; test `Keys_FromKey_StoredKeyRoundTrip`, both lanes). Data's next SpawnJS.Cryptography also adds `PortableEd25519Key.HasPrivateKey`. Ships as Swarm 0.2.10 with the save/load wrapper once that is out.
3. **Lease timing (L): DONE (Seven, 2026-11-30): `SwarmCoordinator.DefaultLeaseDuration` = 6 s, used by a new constructor without a duration** (the old one, taking L, stays). Basis: the hidden-tab lease bench below (no lapse in 10 min at L = 6 s on 0.2.3+) and the re-measured desktop numbers on RTC 2.5.3 (`_TestStats` bench "swarm-reconnect", 590fef8): connect 1.52 s median; kill to detected 6.0 s at 6 beats (was 7.0 on 0.2.1), 3.0 s at 3 beats (was 4.0). Test `Lease_DefaultDuration_SixSeconds_ElectsAndFailsOver` (elects, then fails over within 2.5 x L; ~13 s; red when the constructor ignores the default). Ships with the next Swarm release. Original item: measured against real reconnect times, not picked by hand. `SwarmCoordinator` takes L as a required constructor argument (no default) until it is measured; the tests use 2 s.
   - **Desktop measured (Seven, 2026-11-29, `DemoConsole bench-reconnect`, peer in its own process, 8 rounds, `_TestStats` bench "swarm-reconnect"):** a fresh peer reaches an authenticated session in 1.67 s median (max 2.13 s); a KILLED peer (no goodbye, no SCTP ABORT) keeps looking online for 17.48 s median (17.29 to 17.52: a fixed ICE/consent timeout in the SIPSorcery fork).
   - **What it means:** failover after a coordinator crash is the lease, not session loss. The dead coordinator still ranks highest and looks online, so the next member is rank position 1 and claims L/2 (`ClaimStagger`) after the lease lapses: failover is about 1.5 x L while that is under ~17.5 s. A restarted coordinator reconnects in ~1.7 s but has lost its lease state, so riding through a restart is not a goal.
   - **Session heartbeat (built, Data's request for M1 request failover):** every session sends a heartbeat (type 4) on swarm-ctl every 1 s; ANY frame from the peer counts as a sign of life; silence for 3 beats closes the session `PeerUnresponsive`. Re-measured: kill to detected **3.99 s** median (3.95 to 4.01), down from 17.48 s. Handshake version 2: a 0.1.0 peer would treat a heartbeat as a Seq violation, so 1 and 2 refuse each other at the handshake. Coordinator failover drops with it: the dead coordinator leaves the online list after ~4 s, so with L = 6 s the next member is rank position 0 when the lease lapses (~6 s, not ~9 s).
   - **Browser caution (Data, from Yoda's history):** Chrome throttled a covered or background page's timers to 1 s and then 60 s (intensive throttling); the fix there was no-throttle flags a real user's tab will not have. A background-tab coordinator or heartbeat sender could miss beats by a minute. Measure a hidden tab with a live RTC session (setTimeout-driven renewals and heartbeats) before choosing browser defaults; until then the Hive planner prefers desktop or foreground peers as coordinators (registry Priority).
   - **Hidden tab measured (Seven, 2026-11-29, PMT `Bench.HiddenTabTimers`, PMT_BENCH=1):** a BACKGROUND tab (a new tab in front; `document.visibilityState` checked hidden at the start and end) holding a live Swarm session with a desktop peer, sending a tick from a 1 s `Task.Delay` loop: visible gaps median 1006 ms; background gaps **median 1974 ms, p95 2043 ms, max 3393 ms** over 7 minutes, with no 60 s intensive throttling in minutes 5 and 6; visible again median 1003 ms. The session stayed up, but the worst gap is within 0.4 s of the 3 s heartbeat silence limit. One machine, Chrome 158, 7 minutes; longer runs, battery saver and other browsers are unmeasured. A Playwright-driven page never reported hidden (behind another window, minimized, focus emulation off: three runs refused by the bench's visibility guard), so the bench launches plain Chrome and drives it over raw CDP.
   - **Heartbeat default raised to 6 missed beats (Data agreed, 2026-11-29):** a false PeerUnresponsive kills a healthy browser peer's working stream and forces a re-send, which is worse than 2-3 s slower crash detection; 6 s is 1.77x the worst background gap seen, on one machine over 7 minutes. Crash detection is ~6-7 s by default; a desktop-only hive sets `MissedBeatsBeforeClose = 3` for ~4 s. **Measured on the released 0.2.1 build: 6.98 s median (6.01 to 7.01).** CORRECTION: the "6.05 s" in commit f0e4d0d's message came from a bench run after a red-check restore that kept an old file timestamp, so it most likely ran the no-heartbeat binary (silence then counts from session start, not from the kill); disregard it. The "3.99 s" for 3 beats has the same caveat and was not re-measured.
   - **To measure, not assumed (Data's idea):** send the browser's heartbeats from a dedicated Worker. Background throttling targets the page's main thread, so Worker timers may hold 1 s; if a measurement shows that, browser peers could go back to 3 beats.
   - **Measured (Seven, 2026-11-30, `Bench.HiddenTabTimers`, 10 hidden minutes, `_TestStats` bench "swarm-hidden-tab"):** page 1 s timer hidden median 1967 ms, max 2968 ms; a dedicated **Worker's 1 s timer holds the rhythm (median 1001 ms) but still spikes to 2812 ms**; the tab's **answer to the desktop's ping (a network event, no timer) arrives with a 25 ms median round trip, worst gap between answers 2074 ms**, 0 of ~650 pings unanswered; no intensive throttling in minutes 5 to 9; the session never closed; visible again (front tab closed, checked visible) back to ~1003 ms. One machine, Chrome 158, one run.
   - **Built: heartbeat echo (instead of a Worker).** A session answers each received heartbeat at once, from the receive event, with a marked heartbeat (id byte 0 = 1), and never answers a marked one. A background tab then shows life through its network events (worst 2.07 s) rather than its timers (worst 2.97 s). Wire-compatible with 0.2.0 / 0.2.1 (they check only the id's length). Default stays 6 beats while non-echoing peers may be present. CORRECTED by a second 10-minute run (2026-11-30, same machine): worst answer gap 2609 ms (the first run's 2074 ms was not the worst case), Worker timer 2556 ms, page timer 3438 ms; so 3 beats would leave only ~1.15x over the worst answer gap seen, too thin to recommend for browser peers. Keep 6 where browsers may be. Not yet covered: two BACKGROUND tabs talking to each other (both sides' beats are timer-driven, so the echo does not help there), longer runs, battery saver, other browsers.
   - **Built: `SwarmConnector.HeartbeatInterval` / `MissedBeatsBeforeClose`.** The session's settings are init-only and the connector creates the sessions, so "a desktop-only hive sets 3 beats" was not possible for any connector user until now.
   - **Lease in a hidden tab, measured (Seven, 2026-11-30, `_TestStats` bench "swarm-hidden-tab-lease"):** the TAB held an L = 6 s lease (rank 0) for 10 hidden minutes, a desktop coordinator watching: no lapse, no change of coordinator. But renewals that are 2 s apart when visible became **median 2970 ms, max 5176 ms** apart when hidden, and the **least lease left before a renewal was 1809 ms**. Cause: the renew check (`Since(lastRenew) >= L/3`) runs on the tick timer, and throttled ticks (~2 s) round each renewal up to the next tick. So a hidden-tab coordinator holds its lease but does NOT survive one lost renewal, which L = 6 s was chosen for.
   - **Built in 0.2.3: renew from peers' heartbeats too.** The renew check also runs on each received heartbeat. Re-measured on the 0.2.3 release (same bench, 10 hidden minutes): renewal gap **median 2024 ms (was 2970), p95 2719, max 3595 (was 5176)**, least lease left **2410 ms (was 1809)**, no lapse. A single lost renewal now leaves ~4 to 5.6 s between renewals, inside L = 6 s. Timer/echo numbers in this third run: page timer max 2970 ms, Worker 2542 ms, ping-answer gap max 2733 ms.
   - **Bench limit:** the visible-again phase is unreliable on GATEGAMER: after closing the front tab, json/activate and CDP Page.bringToFront the page still reported hidden in two of three runs (likely Chrome's window occlusion on a desktop in use). The hidden-phase numbers are unaffected; ignore visible-again unless `visibleAgainState` is 'visible'.
   - **Proposed default: L = 6 s** (renewal every 2 s, so one lost renewal is survived; failover ~9 s, half of crash detection). NOT set as a default yet: the browser side is unmeasured. A browser coordinator in a background tab may have its timers throttled and miss renewals; how much, with live WebRTC on the page, is unknown and must be measured before a browser coordinator is supported.
