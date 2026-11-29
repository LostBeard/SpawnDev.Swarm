# Changelog

## 0.1.0 (2026-11-29)

First release. Membership, identity, authority and transport for a swarm of trusted devices on WebRTC, browser and desktop .NET.
Design and threat model: `Plans/PLAN-Swarm.md`. Gate on GATEGAMER: 116 of 116 (57 browser, 57 desktop), every security guard red-checked.

- **Canonical bytes and keys**: one fixed binary encoder/decoder with domain tags; Ed25519 device and owner keys (`SwarmKey`); the hive id
  derived from the root owner key.
- **Owner-signed registry** (`SwarmRegistry`, `RegistryVerifier`): strictly increasing Seq, signer must be the pinned root or an active
  owner of the current verified registry, re-encoded signature check, at least one owner; root rotation only by the current root.
- **Handshake** (`SwarmHandshake`): each side signs a transcript hash of both Hellos plus the DTLS fingerprints DTLS actually verified
  (SpawnDev.RTC 2.5.0 `GetDtlsFingerprintsAsync`), so a forged key, a replayed proof or a man in the middle fails.
- **Sessions** (`SwarmSession`): per-channel Seq, fragmentation, one authorization gate (every type registered with a minimum role, re-read
  from the current registry per message), close on revocation, lost peer or throwing handler, credit flow control, goodbye frame.
  Application message types start at 256 (`FirstApplicationType`); 16 to 255 are Swarm's own services.
- **Pairing** (`SwarmPairing`): QR code with a single-use token and a commit-before-reveal 6-digit short authentication string.
- **SwarmConnector**: joins the hive's room on a WebTorrent-protocol tracker and turns each peer into an authenticated session;
  `ConfigureSocket` sets the tracker socket's options (desktop: pin a self-hosted tracker's certificate).
- **Term-and-lease coordinator** (`SwarmCoordinator`, `SwarmLease`): one coordinator per term among online eligible members; leases timed
  on each receiver's monotonic clock; higher term wins, then rank; claims in rank order after expiry; owner override; a registry that
  revokes the coordinator ends its lease at once.
