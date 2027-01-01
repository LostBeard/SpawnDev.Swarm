# SpawnDev.Swarm

Membership, identity, authority and transport for a swarm of trusted devices on WebRTC: browser (Blazor WASM) and desktop .NET from one codebase.

[![NuGet](https://img.shields.io/nuget/v/SpawnDev.Swarm.svg)](https://www.nuget.org/packages/SpawnDev.Swarm)

**Status:** released and in use (0.3.15 on nuget.org, 2026-12-16). It is the layer under [SpawnDev.Hive](https://github.com/LostBeard/SpawnDev.Hive), and through it SpawnDev.AI's hive and SpawnGen. Every release passes the full PlaywrightMultiTest gate in both lanes (desktop and browser, 278 tests as of 0.3.15). Design, security decisions and open items: [Plans/PLAN-Swarm.md](Plans/PLAN-Swarm.md). Release history: [CHANGELOG.md](CHANGELOG.md).

## What it does

- **Identity.** Each device has an Ed25519 key (`SwarmKey`), kept non-extractable where the platform allows (`SwarmKey.LoadOrCreateAsync`).
- **Authority.** An owner-signed, sequence-numbered registry (`SwarmRegistry`) lists members, roles, priorities, owners and revocations. Every device verifies it (`RegistryVerifier`) against the root it pinned at pairing.
- **Owner takeover.** A co-owner can take over from a lost root (`RootRotation`). The verifier keeps a checked rotation chain, refuses superseded roots, detects forks, and persists its trust state across restarts. A device paired after a takeover takes the chain leading to its pin as history.
- **Pairing.** An owner's device (the root's or a co-owner's) issues a one-time invite (QR or link) carrying the hive id, root, tracker and the new member's role (`PairingHost.CreateInvite`). The joining device meets the host through the tracker (`SwarmPairing`).
- **Handshake.** Every connection proves the peer holds an enrolled key, bound to that connection's DTLS fingerprints (handshake v4; v3 still accepted). Registries and rotation chains are exchanged in the handshake.
- **Sessions.** Framed control messages and chunked bulk payloads on two data channels (`SwarmSession`), with per-channel sequence numbers and credit-based flow control. Roles are checked on every message. A heartbeat detects a vanished peer, and close reasons are reported (`SwarmCloseReason`).
- **Discovery.** `SwarmConnector` meets the hive's members through a WebTorrent-protocol tracker room derived from the hive id. It can use tracker-issued TURN credentials (`UseTrackerTurn`).
- **Registry push.** A newer registry or rotation adopted by any member reaches connected members over their open sessions (`SwarmRegistrySync`). A device that is removed, or that leaves (an owner signing itself out), learns or tells it at once.
- **Coordination.** A term-numbered lease (`SwarmCoordinator`) decides which member coordinates. Rank comes from registry priority. Partitions heal deterministically, and a member that has not met anyone waits for higher-ranked members before claiming.
- **Relaying.** `SwarmRelayer` floods signed lease messages and registry offers to members without a direct session.

## Where to look

- **API by example:** the tests in `SpawnDev.Swarm.Demo.Shared/UnitTests/` (`SwarmTestBase.*.cs`), run in both lanes. Each test's summary says what it guards and why.
- **Gate:** `dotnet test PlaywrightMultiTest/PlaywrightMultiTest.csproj -c Release`. The test server hosts a tracker with ephemeral TURN credentials and a loopback TURN server.

Built on [SpawnDev.RTC](https://github.com/LostBeard/SpawnDev.RTC) and SpawnDev.SpawnJS.Cryptography. Used by [SpawnDev.Hive](https://github.com/LostBeard/SpawnDev.Hive) (model-level hive). SpawnDev.ILGPU.P2P, deprecated for its security flaws, is to be re-pointed at Swarm.

## License

MIT. See [LICENSE.txt](LICENSE.txt).

Desktop programs also get a fork of SIPSorcery through SpawnDev.RTC. Its license has an additional restriction (region, non-commercial use): see the [license of SpawnDev.RTC](https://github.com/LostBeard/SpawnDev.RTC/blob/master/LICENSE.txt). Browsers do not use it, and we are replacing it with our own MIT code.
