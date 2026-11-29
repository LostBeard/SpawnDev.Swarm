# SpawnDev.Swarm

Membership, identity, authority and transport for a swarm of trusted devices on WebRTC - browser and desktop .NET from one codebase.

- Devices are enrolled by the swarm owner (QR pairing), and every connection proves it holds an enrolled key, bound to that connection's DTLS fingerprints.
- Roles come from an owner-signed registry and are checked on every message.
- A term-numbered lease decides who coordinates; partitions heal deterministically.
- Framed control messages and chunked bulk payloads with flow control, with no copies through the .NET heap.

Status: spec for review. See [Plans/PLAN-Swarm.md](Plans/PLAN-Swarm.md).

Used by [SpawnDev.Hive](https://github.com/LostBeard/SpawnDev.Hive) (model-level hive) and [SpawnDev.ILGPU.P2P](https://github.com/LostBeard/SpawnDev.ILGPU) (kernel-level distributed compute). Built on [SpawnDev.RTC](https://github.com/LostBeard/SpawnDev.RTC).

## License

MIT. See [LICENSE.txt](LICENSE.txt).
