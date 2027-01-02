# Changelog

## Not released yet

- **`SwarmLink` could miss the opening of a channel** when it opened in just that moment, and then gave up after 20 s.

## 0.3.30 (2027-01-01)

- **A device whose page was closed is noticed sooner,** if the tracker is the next SpawnDev.RTC.Server: it says that the device's connection has ended, the session asks the device itself and closes after
  two heartbeats of silence instead of six. A device that only lost the tracker answers and stays.

## 0.3.29 (2027-01-01)

Works with 0.3.0 and later. Nothing changes on the wire. SpawnDev.RTC 2.5.31 -> 2.5.32:

- **Devices that started at the same moment often needed 5 s more to find each other.** The first one there heard of nobody and made no offers, and waited before it acted on the others.
  Now it makes them as soon as it hears of more devices than it made offers for.
- **Two devices that started at the same moment could each give up the connection the other one kept,** and needed up to 18 s for the next one.

## 0.3.28 (2026-12-31)

Works with 0.3.0 and later. Nothing changes on the wire. SpawnDev.RTC 2.5.30 -> 2.5.31:

- **In Safari and on iPhones, devices now and then did not connect,** when several connections were made at the same moment.
- **A device on an iPhone that left could stay connected for the others for a while.**

## 0.3.27 (2026-12-31)

Works with 0.3.0 and later. Nothing changes on the wire. SpawnDev.RTC 2.5.29 -> 2.5.30:

- **A desktop device on a busy PC could be connected and still get no session,** because its data channels never opened.

## 0.3.26 (2026-12-31)

Works with 0.3.0 and later. Nothing changes on the wire. SpawnDev.RTC 2.5.28 -> 2.5.29:

- **A first connection that fails is made up for within seconds.** Two devices whose first attempt failed met again with the next regular announce, up to two minutes later. Now a
  device looks again as long as the tracker counts more devices in the hive than it is connected to: after about 5, 12 and 30 s.
- **A device that starts while the tracker is away gets into its hive when the tracker is back,** and devices are back within seconds of a tracker's restart, not minutes.
- **Announcing costs a device much less.** Each announce made five new connections, whoever was there. Now it makes one for each other device in the hive, five at most, and none
  when all of them are connected.

## 0.3.25 (2026-12-29)

Works with 0.3.0 and later. Nothing changes on the wire. SpawnDev.RTC 2.5.27 -> 2.5.28:

- **An iPhone connects without waiting 25 seconds first.** It needed 26 or 51 seconds.
- **Devices find each other again within seconds after the tracker was away.** A lost device was searched for only in the first 25 s. When the tracker was away
  for longer, as at a restart of the hub, and the first connection after it failed, the next attempt came with the regular announce, up to two minutes later.

## 0.3.24 (2026-12-28)

Works with 0.3.0 and later. Nothing changes on the wire. SpawnDev.RTC 2.5.26 -> 2.5.27:

- **Security (desktop): a process could end with a stack overflow while it received.** A TURN server that ended its TCP connection, for example at a restart, was
  enough, and so were many empty UDP packets in a row at an open port. All earlier versions are affected; browsers are not.
- Relayed connections of browsers no longer end after nine minutes, once the TURN server runs SpawnDev.RTC.Server 2.5.27.

## 0.3.23 (2026-12-28)

Works with 0.3.0 and later. Nothing changes on the wire. SpawnDev.RTC 2.5.25 -> 2.5.26:

- **A phone that was locked or in the background is back within seconds.** It took minutes: its line to the tracker was dead without a sign, its first offers
  after the reconnect had no way through a router, and a page that Android had frozen did not notice that it goes on. Measured on a Galaxy S25 and a Pixel 9
  over the internet: 12 of 12 returns within 5 seconds. While it is in the background the phone is still gone: Android takes its network after about 5 seconds.
- **After a reconnect to the tracker the first connections work over the internet,** on every device that uses the tracker's TURN server.

## 0.3.22 (2026-12-28)

Works with 0.3.0 and later. Nothing changes on the wire.

- **Two devices that lose their connection find each other again within seconds** (found by Worf and Lore in BrainSpawn). Both waited for the tracker's
  next regular announce, up to 120 s on the hub. Now a device that lost a peer without a goodbye (`ChannelClosed`, `ConnectionLost`,
  `PeerUnresponsive`) announces after 1, 8 and 25 s, until it has a session with it again. One announce serves all peers that were lost, at
  most one every 5 s. It works when one of the two has this version.
- **A page that was busy for more than 6 s no longer takes its peers for dead.** Its heartbeat timer could run before the messages that had
  arrived meanwhile, and it closed connections that were fine. After a stall of its own a device takes in what is waiting before it judges.
- **Security (desktop, SpawnDev.RTC 2.5.25): one malformed acknowledgement from a connected peer could stop a data channel connection for good, with one processor core at full load.**
- Desktop: data channels use the line (many times faster over Wi-Fi) and recover from lost packets sooner.

## 0.3.21 (2026-12-27)

Works with 0.3.0 and later. Nothing changes on the wire.

- **Fix (desktop, SpawnDev.RTC 2.5.24): connections on a busy computer lost packets and sometimes ended as `PeerUnresponsive`.** 440 runs of two devices
  that connect and talk, ten at a time, on a busy PC: no connection ended and no gap from a lost packet. With 0.3.20, 22 of 400 runs had such gaps, 1,017 in all.
- **Fix (desktop): a device no longer keeps a thread for every peer that left.**
- SpawnDev.SpawnJS.Cryptography 2.2.1 -> 2.2.3.

## 0.3.20 (2026-12-25)

Works with 0.3.0 and later. Nothing changes on the wire.

- **Two devices that offer each other a connection at the same moment could miss each other** until the next announce. When the answer to its own
  offer came while a device still worked on the other's, and that one won, it gave the new connection's channels to the one it had just given up.
- **A device that stays in the hive for hours no longer collects connections**: those of offers that nobody answered stayed open, up to five with every
  announce (SpawnDev.RTC 2.5.23), and the connector kept a record of each one it ever had.
- `SwarmConnector.OnHandshakeFailed` is raised on both sides when no connection opens (`Timeout`). The device that answered the offer heard nothing.

## 0.3.19 (2026-12-25)

Works with 0.3.0 and later. Nothing changes on the wire. The fix works from the device that has it: update every device.

- **What a device takes on while it is still connecting reaches the other side** (found by Worf with two owners in BrainSpawn). Two devices compare
  their registries early in the handshake, and the session gets pushes only after it. A registry, a takeover, a conflict or a piece of history that
  one of them took on in between went to every other peer and never to this one, until the next change or the next connection. An owner that signs
  its dropped change again as soon as `RegistryForked` is raised met this often. Now a session begins with what the peer does not know yet.
- **A device that is removed from the hive while it is connecting gets no session.** The handshake judged it by the registry of a moment before, so
  the app was given a session with it, which ended only at its first message or after the missed heartbeats. Now `SwarmConnector` checks again: the
  app hears `OnHandshakeFailed` (`PeerRevoked` or `PeerNotEnrolled`), and the removed device is still told. The same when this device itself leaves.
  - If you create sessions yourself, without `SwarmConnector`: call `SwarmSession.OnRegistryChanged` once after the handshake.
- `PairingHost.CreateInvite` and `ListenAsync` say exactly why this device cannot let a new one in, instead of naming two possible reasons.

## 0.3.18 (2026-12-25)

**A hive with more than one owner should update: security.** Up to 0.3.16 the removal of a device could fail without a word:

- An owner's device that was lost or stolen could keep itself in the hive, by signing a registry with the same number before the one that removed it.
- When an owner that the hive's first owner had not named itself had removed a device, another device could go back to an older registry after a restart, in which the
  removed one was still a member, until it met another member.

Both are fixed by the changes under 0.3.17, which was not released on its own. A hive with a single owner is not affected.

Works with 0.3.0 and later. Nothing changes on the wire since 0.3.17.

- **In a browser, a payload can stay in JavaScript** (asked for by Worf, for pictures and sounds between a phone and a PC). Until now every message
  was copied into .NET's memory and back. `SwarmSession.SendAsync(type, Uint8Array, channel)` sends from JavaScript's memory;
  `SwarmSession.RegisterInJS(type, role, handler)` receives there: the handler gets a `SwarmJSMessage` whose `Payload` is a `Uint8Array`
  that it owns and disposes. Only the heads of the frames are read in .NET. The other side can use either way, on desktop or in a browser, and
  can be an older version. On desktop both throw `PlatformNotSupportedException`; use the calls with bytes there.
  - Send files on `SwarmChannelKind.Bulk`, so that control messages do not wait behind them.
- **An owner whose change was dropped is told so whichever device it meets first** (found by Worf with five devices in BrainSpawn). Two owners changed
  the hive while apart, and one of them let a new device in. That device knows only the registry it was let in with; an owner that met it first took
  that one and never heard that its own change was gone: a device it had removed was a member again without a word. Now a device keeps
  in mind what it does not know, also across a restart, and `RegistryForked` is raised as soon as another device can say.
  - So `RegistryForked` can come later than `Accepted`, and after a restart.
  - Devices remember the last 32 registries. For a device that was away for longer, `RegistryForked` is raised when something its own registry said
    is no longer so, with `LastCommonSeq` null.
  - A device no longer passes its own dropped registry on as one that the current registry follows.
  - While something is unsettled the trust state has format 3 (`TrustStateFormatUnsettled`), which an older version refuses to restore.

## 0.3.17 (not released on its own: part of 0.3.18)

Works with 0.3.0 and later. The handshake version goes from 4 to 5; an older member gets the messages it knows, so what is new below for
co-owners needs 0.3.17 on both sides.

- **Pairing: the message that lets the new device in could be lost** (found by Worf in BrainSpawn on a busy PC: the owner's device said
  enrolled, the new one `ChannelClosed`). `ListenAsync` closed the connection right after its last message, and closing a connection
  discards what the other side has not received yet. The same went for a reject reason, in pairing and in the handshake. The side that
  sent the last message now keeps the connection until the other side, which has read it, closes (at most 5 s after the message left).
  - The new device tells the owner's device when it cannot use its enrollment: `ListenAsync` then returns `PeerRejected` with the reason.
  - Pairing over your own channel (`AcceptAsync`): on success the channel stays open and is yours, as before; let the new device's side
    close first. `PairingGuest.JoinAsync` now closes the channel on every outcome but `Enrolled`.
- **A device that closes a session or shuts down says why, also on a busy link.** The connection was closed right behind the goodbye, which
  could drop it: the peer then saw `ConnectionLost` or `ChannelClosed` instead of `RemoteClosed`. `Closed` still completes at once;
  the connection follows when the peer has closed its side. `SwarmConnector.GoodbyeFlush` is now the longest wait (2 s, was a fixed
  250 ms), and `DisposeAsync` goes on as soon as every peer has its goodbye.
- **A message that its sender cancels halfway no longer stays in the receiver's memory** until the session closes (Worf). The receiver lets
  go of the parts when the next message comes on that channel, so it keeps at most one unfinished message per channel.
- **A co-owner can let a new device in** (Worf). The new device knows only the hive's root from the invite, and refused a registry
  that a co-owner had signed (`SignerNotAuthorized`). A member that was away while an owner was added had the same trouble in the
  handshake. A registry now travels with the registries that prove its signer, in pairing, in the handshake and in pushes. New:
  `RegistryVerifier.CurrentProof`, `AcceptAsync(registry, proof)`, `AcceptRootRotationAsync(rotation, era, eraProof)`,
  `CanIntroduceDevices(ownerKey)`. `PairingHost.CreateInvite` throws `InvalidOperationException` when this owner cannot let a device in,
  which is so for a co-owner between a takeover and the first registry the new root signs.
- **Two owners that change the hive while they cannot reach each other** (Worf) both signed the same number, each side refused the other's as
  not newer, and the hive stayed split until somebody signed again; then one change was gone without a word. Now every device keeps
  the same one as soon as they meet: the one that takes away the other's signer, else the root's, else the one whose signer's key comes
  first. `RegistryVerifier.RegistryForked` tells which change was dropped, with both registries, also when one side had signed more
  than the other. `LastCommonSeq` says where the two lines parted (null when that is not known for certain) and `WasCurrent` whether this
  device followed the dropped one: then every change its owner made above that number is gone, and the app can make it again.
- **A restarted device forgot registries that a co-owner's co-owner had signed**, a removed device included, and went back to the last one
  the root signed until it met another member. The trust state now holds what proves the current registry. A hive with more than one owner
  gets a new format for it (`TrustStateFormatWithProof`), which older versions refuse; one with a single owner keeps the old one.
  Keep `ExportTrustState()` from pairing on: a registry signed by a co-owner cannot be verified from the root alone.
- `SwarmRelayer` without a `SwarmRegistrySync` closed the session on a push that carried a rotation chain; it now takes every kind.
- SpawnDev.RTC 2.5.20 -> 2.5.21: a page that stays open can go on meeting devices after 500 connections, and a published browser app no
  longer carries the desktop WebRTC code (about 10 MB before compression). Own trim settings for it can go.
- The library can be trimmed and compiled ahead of time: a published app keeps only what it uses of it.
- The package has the SpawnDev icon.

## 0.3.16 (2026-12-17)

Wire-compatible with 0.3.15.

- SpawnDev.RTC 2.5.19 -> 2.5.20 (SpawnDev.SIPSorcery 10.0.22): when one packet from a browser was lost, a desktop member threw away
  nearly everything that followed it and the session could stall for seconds to minutes, most of all with many small messages.

## 0.3.15 (2026-12-16)

Wire-compatible with 0.3.14.

- New: `SwarmSession.GetSelectedRouteAsync()`: how a session's data travels, direct or through a TURN relay, with both candidate
  types and the addresses when known (for SpawnGen's cross-network hive drive). Test `Session_SelectedRoute_IsReadable`.
- SpawnDev.RTC 2.5.18 -> 2.5.19: a dropped tracker socket reconnects after 1-5 s (was 20 s to 5.5 min), during which no new member could
  find this one. A self-hosted `SpawnDev.RTC.Server` tracker no longer drops live members between announces when its announce
  interval is over 60 s; hub.spawndev.com did that until 2026-12-16 06:30 UTC.
- PlaywrightMultiTest: a browser lane that does not start now fails the run.

## 0.3.14 (2026-12-14)

Wire-compatible with 0.3.13.

- SpawnDev.RTC 2.5.17 -> 2.5.18 (SpawnDev.SIPSorcery 10.0.21). A desktop data channel's `OnBufferedAmountLow` was emulated by
  polling `bufferedAmount` every 20 ms; a sender that waits on it sat up to a poll interval with an empty SCTP queue. It is now
  raised natively from the SCTP send loop: SpawnDev.WebTorrent's desktop seeder to Chrome went from 2.8 to 17.5-23.1 MB/s with
  the same 64 KB threshold. Swarm waits on it in `SwarmSession` and `SwarmControlChannel`, so a desktop member's backpressured
  sends now resume as soon as the buffer drains (not measured separately for Swarm).

## 0.3.13 (2026-12-14)

Wire-compatible with 0.3.12.

- SpawnDev.RTC 2.5.16 -> 2.5.17, which adds `IRTCPeerConnection.GetSelectedRouteAsync()`: whether a member connection runs direct or
  through the tracker's TURN relay. Measured off-network with BrowserStack the same day: our LAN to BrowserStack machines direct
  (STUN), BrowserStack to BrowserStack relayed through the hub's TURN.
- `TrackerTurn.PrepareAsync` / `Merge` now call RTC's `TrackerSignalingClient.PrepareTurnAsync` and
  `RTCPeerConnectionConfig.WithTurn`, the same logic moved into RTC so any RTC app gets it. Same behaviour; the tracker's reason for
  not issuing TURN now also arrives through `TrackerSignalingClient.OnWarning`.

## 0.3.12 (2026-12-13)

Wire-compatible with 0.3.11.

- Security: SpawnDev.RTC 2.5.12 -> 2.5.16. RTC up to 2.5.15 referenced `Microsoft.AspNetCore.Components.Web` 10.0.2, whose
  `Microsoft.Extensions.Validation` 10.0.2 is affected by CVE-2026-136568 / GHSA-rqwp-67g9-2w53 (ASP.NET Core denial of service,
  `>= 10.0.0 < 10.0.16`); every consumer's restore warned NU1903. RTC 2.5.16 is on Components.Web 10.0.16.
- The same move brings RTC 2.5.13-2.5.15's signaling-client fixes (BEP 21 per-announce seeder state; an announce whose offers took
  time sends the newest stats; an announce for a room left meanwhile is dropped instead of rejoining it). SpawnGen referenced
  RTC 2.5.15 directly for these and no longer needs to.
- PlaywrightMultiTest: SpawnDev.RTC.Server fallback package 2.5.12 -> 2.5.16. Demo: `Microsoft.AspNetCore.Components.WebAssembly`
  (+ DevServer) 10.0.2 -> 10.0.16, SpawnDev.SpawnJS 3.0.12 -> 3.0.14.

## 0.3.11 (2026-12-08)

Wire-compatible with 0.3.10.

- Fix: `PairingGuest.JoinViaTrackerAsync` with an EXPIRED invite searched the tracker for the owner for its whole timeout (2 min
  by default), though the owner stops listening when the invite expires. The joiner saw nothing happen (Lore, SpawnGen's live
  two-device check, 2026-12-07). It now returns `TokenExpired` at once ("the invite expired at HH:mm:ss UTC: ask the owner for a
  new one") and never searches past the expiry. `PairingGuest.InviteClockSkew` (30 s) allows for the two devices' clocks.
  Test `Pairing_ViaTracker_ExpiredInvite_FailsAtOnce`, red-checked (without the fix it runs into the 90 s test timeout).
- PlaywrightMultiTest: `PMT_SKIP_BROWSER=1` runs the desktop lane alone; the static server and its test tracker still start.

## 0.3.10 (2026-12-02)

Wire-compatible with 0.3.9. An older peer shows the new close reason as its number.

- **A session loop that fails is no longer silent.** The heartbeat loop and the two channels' receive pumps ran as tasks nothing
  observed, so an exception ended a loop unseen. A dead heartbeat loop meant a vanished peer was never detected: the session
  just stayed open.
  - Now a faulted loop closes the session with the new `SwarmCloseReason.LoopFailed`, and `CloseDetail` names the loop and the
    exception.
  - This adds diagnostics, not a fix of a known failure: Data's intermittent hive-failover-unit, where a session stayed open
    30 s after its peer's connection closed under load, was being caught when this shipped. RESOLVED after release (Data,
    2026-12-02): not Swarm. B's session had closed at once (the ABORT arrived), and the hang was the test's own cancelled call
    failing over to a test peer that never ends a cancelled request. Fixed in that test.
- Test `Session_HeartbeatLoopFails_ClosesLoopFailed` (both lanes). It is red without the close: the session stays open.

## 0.3.9 (2026-12-02)

Wire-compatible with 0.3.8.

- **Fix: a device that shut down left its peers to see `ChannelClosed` instead of `RemoteClosed`** (Data, SpawnDev.AI
  hive-m1-test: the browser client of a desktop host that closed, about 1 run in 4 on 0.3.8).
  - `SwarmConnector.DisposeAsync`, which `HiveMember.DisposeAsync` calls, disposed the room handler and its connections without
    closing the sessions, so no goodbye was ever sent. 0.3.8's grace could not help: there was no goodbye to wait for.
  - Now it closes every open session first (each sends its goodbye), waits `GoodbyeFlush` (250 ms, a precaution for slow
    links), then closes the connections.
- Test `Connector_Dispose_PeerSeesRemoteClosed` (both lanes). It is red without closing the sessions first (B saw
  ChannelClosed, 3 of 3). The 250 ms wait itself could not be shown necessary on the loopback test lanes: the goodbye arrives
  without it there.

## 0.3.8 (2026-12-01)

Wire-compatible with 0.3.7.

- **Fix: a peer that closed its session could be reported `ChannelClosed` instead of `RemoteClosed`** (Data, SpawnDev.AI
  hive-m1-test, intermittent).
  - A closing session sends its goodbye on the control channel and then closes both channels. They are separate SCTP streams
    with no order between them, so the bulk channel's close could be handled before the goodbye arrived.
  - Now, when the bulk channel closes while the control channel is still open, the session STOPS at once: every send fails, and
    a sender waiting for credit or buffer space wakes and fails. Only the reason waits, up to `ChannelCloseGrace` (500 ms), for
    the goodbye: `RemoteClosed` if it comes, `ChannelClosed` otherwise. The control channel's own close still settles at once,
    because its goodbye always arrives before it.
  - Tests `Session_BulkClosedBeforeGoodbye_StillRemoteClosed` and `Session_BulkClosed_SendFailsAtOnce_ThenChannelClosed` (both
    lanes).

## 0.3.7 (2026-12-01)

Wire-compatible with 0.3.6.

- **Fix: a member that started before meeting anyone could claim the lease alone (a startup split-brain)** (Data's 3-machine
  Hive M2, 2026-12-01).
  - A member that had heard no lease claimed after one lease duration, at its rank among the members it was CONNECTED to.
    Not yet meshed, it ranked itself first, claimed, and its Hive node planned the hive alone while the real coordinator was
    planning it too.
  - That run sent one host a share of the whole shared device while another held half of it: 12732 MB promised on an
    8488 MB device for about 0.8 s.
  - Now, until a member has heard any lease, it counts every eligible member the REGISTRY ranks above it, connected or not.
    So it waits k x `ClaimStagger` beyond the first lease duration and meets them first.
  - Once a lease has been heard, rank is among online members again, so an offline top member cannot stall the hive. A truly
    lone member still claims, later.
  - SpawnDev.Hive 0.3.4 adds the safety net, which holds whatever the timing: a coordinator with a partial view never grows a
    share.
- `SwarmCoordinator.Registry`: the registry the member holds now, for layers that need to know who MAY be in the hive.
- Test `Lease_StartedBeforeMeeting_WaitsForHigherRankedRegistryMember` (both lanes). It is red without the rule: B claims
  before it has met anyone.

## 0.3.6 (2026-12-01)

Wire-compatible with 0.3.5.

- **Fix: an owner leaving its hive now tells the other members** (Lore, found in SpawnGen's browser-owner drive).
  - A device that adopts a registry removing ITSELF (only an owner can sign one that removes the owner) used to close every
    session at once and push nothing. So the members never learned it had left, and kept listing it.
  - Now it pushes that registry to its open sessions first. `SwarmConnector` then waits `RevocationGrace` (1 s, as for a
    revocation) before closing its sessions and raising `RemovedFromHive`. The sessions are still closed when the event fires.
  - The same applies to a member removed by a push: it forwards the registry before going. Every receiver verifies it, and
    one that already holds it only charges the sender's budget.
- `SwarmConnector.DisposeAsync` is safe to call more than once, for example from a `RemovedFromHive` handler and again on
  shutdown.
- Test `Push_SelfRemoval_ReachesPeersBeforeClosing` (both lanes). In it, A stops when told it left, as an app does, so only the
  push can tell B. Red-checked twice: no push before leaving, and closing at once without the grace.

## 0.3.5 (2026-12-01)

Wire-compatible with 0.3.4. No Swarm code change.

- On SpawnDev.RTC 2.5.12 (SpawnDev.SIPSorcery 10.0.20). Fixes PLAN item 2a, the intermittent 20 s "SwarmLink: data channels
  did not open" between two desktop peers (about 1 in 5 full gates).
  - Cause: the ICE responder answered a check from a remote candidate it already knew, but whose checklist entry was not
    made yet, with a binding error. The requester then failed its only pair and stopped checking.
  - Found with 2.5.11's ICE counters; see PLAN-Swarm 2a.

## 0.3.4 (2026-12-01)

Wire-compatible with 0.3.3. No Swarm code change.

- On SpawnDev.RTC 2.5.11 (SpawnDev.SIPSorcery 10.0.19):
  - after a tracker reconnect, `UseTrackerTurn` peers ask for TURN credentials at once, so a tracker restarted with a new
    secret does not leave them holding refused credentials for up to 18 h;
  - `SwarmLink`'s "data channels did not open" error now carries ICE counters that never reset (timer ticks, total checks,
    last success, nomination, controlling side), for PLAN item 2a.

## 0.3.3 (2026-12-01)

Wire-compatible with 0.3.2.

- **Fix (since 0.3.0): a device paired AFTER a takeover could never get a session with a member that held the chain**
  (Lore, reproduced in SpawnGen).
  - Such a device is pinned by its invite to the new root and has no chain of its own. The handshake's Rotations step (and
    0.3.2's push) gave it the chain [old root -> new root]. It judged the first link as a rotation of its own, refused it
    (SignerNotAuthorized: not its pin) and failed the whole handshake. So it never received pushes, and never learned it was
    removed.
  - Now a device with no chain takes the part of a peer's chain that leads to its pin as HISTORY
    (`RegistryVerifier.AcceptHistoryAsync`). The history is checked: every signature, the links joining up, ending at its pin.
    It then refuses the superseded old root and detects a rival out of it as a fork.
  - Restore accepts a chain that passes through the original root, as well as one that starts there.
  - Tests `Takeover_DevicePairedAfterTakeover_TakesHistoryAndConnects` and `Takeover_History_ForgedOrBrokenChainRefused` (both
    lanes). Red-checked four ways: history disabled (the exact failure Lore saw), signatures not checked, links not joining up,
    restore demanding the old start.

- `PairingHost.CreateInvite(validFor, trackerUrl, role, coOwner)`: the device an invite enrolls gets `role` (default Worker),
  and with `coOwner` its key is also listed in the registry's owners (PLAN-Swarm 2e, Lore). Before, pairing always enrolled a
  Worker, so after a takeover a hive whose only Coordinator was the lost device had nobody to hold the lease, and SpawnGen
  had to sign a second registry. Both are chosen by the owner when it creates the invite; the invite does not carry them,
  so the new device cannot ask for more. Test `Pairing_InviteRoleAndCoOwner_Applied` (both lanes), red-checked.

## 0.3.2 (2026-12-01)

Handshake version 4. 0.3.0 and 0.3.1 members (version 3) still connect; they are simply never sent a push.

- **Registry push over open sessions** (`SwarmRegistrySync`; Lore found the gap in SpawnGen, Data hardened the design).
  Before this, a newer registry (a new device, a co-owner, a revocation) reached a member only at its next handshake.
  SpawnGen saw a co-owner still on registry 3 after 60 s while connected to the owner on 4. It then took over from 3 and
  dropped a device.
  - Whenever a device adopts something newer (a registry or a root rotation), it pushes {rotation chain with era registries,
    current registry} to every session whose peer speaks version 4. A member that adopts it pushes on in turn, so each change
    floods once and stops.
  - A newly raised fork is forwarded once, so it surfaces hive-wide.
  - `SwarmConnector` attaches every session (`RegistrySync`). Attach sessions you make yourself (`SwarmLink`) before Start.
  - **Revoked or removed peers close.** On every adoption the connector re-checks every session, after `RevocationGrace` (1 s)
    so the push reaches the removed peer first; each message is already checked against the new registry meanwhile.
  - **The removed device is told:** `SwarmConnector.RemovedFromHive` / `SwarmRegistrySync.RemovedFromHive`; its sessions close.
  - **Bounded receiver:**
    - at most 64 rotation links per push;
    - every push that does not END in an adoption (stale, unauthorised signer, unverifiable) is charged to the peer's budget
      (`NonAdoptingPushesPerMinute`, 30), and an exhausted budget drops pushes before any verification;
    - a push whose signature does not verify closes the session.
  - `SwarmHandshakeResult.PeerVersion`, `SwarmSession.PeerVersion` and `HasHandler`; `SwarmLinkEnd.PeerVersion`.
    `SwarmRelayer` leaves registry sync to `SwarmRegistrySync` when it already owns the session.
  - Tests (both lanes): a newer registry reaches a connected member; a revocation closes the session and tells the removed
    device; removed-not-revoked closes; a takeover reaches a connected member; a version 3 peer is never sent one; a fork
    propagates along A-B-C; the link cap and the stale budget; unauthorised pushes budgeted and a bad signature closing the
    session. Red-checked per rule.

## 0.3.1 (2026-12-01)

On SpawnDev.RTC 2.5.10 (SpawnDev.SIPSorcery 10.0.18). Wire-compatible with 0.3.0.

- **TURN from the tracker** (Lore, for SpawnGen on the SpawnDev hub). A tracker that issues TURN credentials (SpawnDev.RTC.Server
  2.5.5+, e.g. the hub) issues them only on the device's own announce socket, for that socket's peer id, so only the component
  holding the tracker client can ask.
  - `SwarmConnector.UseTrackerTurn`: announces without offers, asks for credentials (kept fresh), then announces with offers,
    so even the first connections get TURN. Each new connection's ICE servers are the app's plus the tracker's TURN entry. The
    app's `IceTransportPolicy` is kept, e.g. "relay" for a relay-only diagnostic. A tracker that offers none raises
    `TurnWarning` and connections go ahead without TURN. `TurnCredentials` shows the current set.
  - `PairingHost.ListenAsync(..., useTrackerTurn)` and `PairingGuest.JoinViaTrackerAsync(..., useTrackerTurn)`: the same for
    pairing.
  - `TrackerTurn.Merge` and `TrackerTurn.PrepareAsync` are public for apps with their own tracker clients.
  - A pairing rendezvous that times out now reports how many connections it made, whether TURN credentials were issued, and
    each connection's state and (desktop) ICE candidates and pairs, in the pairing result's detail.
  - Test server: the tracker issues credentials and gates a TURN server whose relayed address (203.0.113.1) this machine cannot
    reach, so relay-only connections prove the whole path. A second tracker path offers no TURN.
  - Tests:
    - `TrackerTurn_Merge_AddsKeepsAndCopies` and `TrackerTurn_RelayCandidateGathered`;
    - `Connector_TrackerTurn_RelayOnly_SessionOpens` and `Connector_TrackerTurn_NotOffered_WarnsAndConnects`;
    - `Pairing_ViaTracker_TrackerTurn_RelayOnly_Enrolled`.
    The relay-only ones run on the desktop lane only: Chrome sends TURN from its LAN-bound socket, which cannot reach the
    loopback test TURN server (measured). The browser against the real hub is covered by WebTorrent's LiveHub test.
    Red-checked five ways: no per-connection config (connector, pairing), credentials never requested, Merge replacing the
    app's servers, no warning.
  - Found on the way, fixed in RTC 2.5.9/2.5.10: a desktop peer never advertised gathered relay candidates through a tracker,
    and one malformed datagram stopped the TURN server for everyone.

## 0.3.0 (2026-12-01)

**Breaking: handshake version 3.** A 0.3 member refuses a 0.2 member, so upgrade every member of a hive together. The new side
reports `HandshakeFailure.VersionTooOld`, and a 0.3 side refused by a newer one reports the new `LocalVersionTooOld` ("this device
needs an update"). A 0.2 member sees `PeerRejected` with the reason "VersionTooOld". On SpawnDev.RTC 2.5.8.

**Owner takeover (co-owner recovery).** Asked by Lore for SpawnGen, whose browser-created hives have a non-extractable root key
in IndexedDB: if that browser's data is cleared, the hive could never change again. Designed with Data, who hardened it. See
PLAN-Swarm "Owner takeover".
- `RootRotation.CreateTakeoverAsync`: a co-owner (an active owner in `Owners`) makes ITSELF the root. The rotation (v2 record)
  names its signer and the registry seq that authorised it. The verifier accepts it only when the signer is an active, unrevoked
  owner in its current registry. A takeover bound to a registry it lacks is held (`NeedRegistry`, one per old root) and
  re-evaluated when that registry arrives.
- After a takeover the old root is treated as revoked, for registries and rotations, so it cannot take the root back.
- Forks: a second VALID rotation out of the same root (the real co-owner and a thief holding the old root key) raises
  `RotationConflicted` and returns `Conflict`. Nothing is re-pinned, and the device accepts no registry or rotation
  (`Conflicted`) until `ResolveConflictAsync(chosen)`. Junk rivals are refused without a conflict. The app shows each
  contender's `RootRotation.ComparisonCode` (16 base32 characters, ~80 bits), and a person picks on each device.
  `ResolveConflictAsync` refuses when the two codes are equal. The loser is refused from then on.
- Trust state: `RegistryVerifier.ExportTrustState()` (one blob with a leading format byte; `TrustStateChanged` says when) and
  `RegistryVerifier.RestoreAsync(crypto, hiveId, blob)`. These keep the pin, the rotation chain with each rotation's era registry,
  superseded roots, refused rotations and an unresolved conflict. A restore re-verifies rotations and registries, stays
  conflicted, and refuses an unknown format.
- Handshake v3: after Hello, both sides send their rotation chain (new `Rotations` frame). A member pinned to an older root
  follows a takeover in one handshake, and two members on diverged chains both fail with `RotationConflict`. Who sends the
  newer registry is decided by the seqs both Hellos announced.
- Pairing after a takeover needs nothing new: the invite carries the host's current pin.
- Tests (13, red-checked by 14 mutations, one per rule).

## 0.2.13 (2026-12-01)

On SpawnDev.RTC 2.5.8 (SpawnDev.SIPSorcery 10.0.17). Interoperates with 0.2.x.

- **Security: a revoked root can no longer rotate the pin.** `RegistryVerifier.AcceptRootRotationAsync` checked the hive, the
  sequence, that OldRoot was the pinned root and the signature, but never the current registry's revocations. So after a
  co-owner revoked a stolen root key, the thief could sign a rotation to a key of its own. That key then signed registries as
  the root, which undid the revocation and took over the hive. Now a rotation is refused (`SignerRevoked`) when the current
  registry revokes the pinned root or the new root. Found by Data while reviewing Lore's co-owner recovery design.
  - Test `RootRotation_RefusedOnceTheRootIsRevoked`. Red-checked: without the check, the revoked root's rotation is Accepted.
- RTC 2.5.8: the tracker client Swarm signals through serializes its sends (parallel announces could collide on the socket),
  re-announces on reconnect, and waits for a connecting socket. Its TURN server relays between its own allocations.

## 0.2.12 (2026-12-01)

On SpawnDev.RTC 2.5.4 (SpawnDev.SIPSorcery 10.0.15) and SpawnDev.SpawnJS.Cryptography 2.2.1 (2.2.0's DLL carried assembly
version 2.1.6.0; same code). Interoperates with 0.2.x.

- RTC 2.5.4: a desktop `Send` on a data channel that is not open now throws instead of dropping the message. Swarm already checks
  `ReadyState == "open"` before every send.

- Diagnostics for PLAN-Swarm item 2a: a `SwarmLink.ConnectAsync` whose data channels do not open now includes each desktop
  connection's ICE candidates and candidate-pair states (`DesktopRTCPeerConnection.GetIceDiagnostics`) in its TimeoutException, as
  does the handshake tests' link helper. 2a (in-process links failing ICE on both sides, only while the browser lane runs) failed 2
  of 3 release-gate runs of 0.2.11; the next occurrence will say which pairs were checked and whether anything came back.

## 0.2.11 (2026-12-01)

Additive; interoperates with 0.2.x.

- `RegistryVerifier.Accepted`: raised after a registry is adopted as `Current` (always strictly newer), whichever path delivered it:
  a handshake, pairing, relayed sync or the app. A member that only kept registries handed to it directly restarted with an older
  one and refused newer devices until sync caught up (Lore, SpawnGen browser members). Raised synchronously; a throwing listener is
  isolated and never fails the accepting path. Tests `Registry_AcceptedEvent_OncePerAdoptedRegistry` and
  `Registry_AcceptedEvent_RaisedWhenAHandshakeDeliversANewerRegistry` (both lanes), red-checked.

## 0.2.10 (2026-11-30)

Additive; interoperates with 0.2.x. On SpawnDev.RTC 2.5.3 and SpawnDev.SpawnJS.Cryptography 2.2.0 (was 2.1.6).

- **A device keeps one identity across restarts** (PLAN-Swarm 2c, with Data's key store in SpawnJS.Cryptography 2.2.0):
  `SwarmKey.LoadOrCreateAsync(crypto, name)` returns the key saved under `name`, or generates a NON-extractable key and saves it
  first. Also `SaveAsync(name)`, `LoadAsync(crypto, name)` (null when absent; a saved public-only key loads public-only) and
  `DeleteAsync(crypto, name)`. In a browser the key itself goes into IndexedDB and is never exported, so it stays
  non-extractable; on desktop it is a per-user file (DPAPI on Windows). `LoadOrCreateAsync` refuses a public-only key saved under
  the name. Test `Keys_SaveLoad_LoadOrCreateKeepsTheDevice` (desktop + Chrome), red-checked (always creating: the device's key
  changes; loading every key as a signer: refused).
- `SwarmKey.Key` (the platform key, for key storage) and `SwarmKey.FromKeyAsync(crypto, key)`, which wraps a stored SIGNING key
  without copying or exporting it, so a non-extractable browser CryptoKey reloaded from IndexedDB stays non-extractable. A test
  signature must verify under the key's own public key; a public-only key is refused (`ArgumentException`). PLAN-Swarm 2c, asked
  for by Data. Test `Keys_FromKey_StoredKeyRoundTrip` (desktop + Chrome), red-checked (no probe: a public-only key is accepted;
  wrong public key: refused).

## 0.2.9 (2026-11-30)

Additive; interoperates with 0.2.x. On SpawnDev.RTC 2.5.3.

- **Pairing through a tracker.** Before this, `PairingHost.AcceptAsync` / `PairingGuest.JoinAsync` needed a channel the app had
  made itself: an un-enrolled device had no way to find the owner (PLAN-Swarm's QR listed "signaling info", the invite carried
  none). Now:
  - `PairingInvite.TrackerUrl` (extension tag 1, UTF-8, at most 256 bytes); `PairingHost.CreateInvite(validFor, trackerUrl)`.
    An invite without it encodes exactly as before, so older devices still read it; unknown extension tags are skipped.
  - `PairingHost.ListenAsync(invite, confirm)` waits on the tracker until the invite expires; `PairingGuest.JoinViaTrackerAsync(...)`
    finds the owner there. Both meet in a room derived from the invite's secret token (`PairingRendezvous.RoomForTokenAsync`), so
    the tracker learns nothing about the hive. Only the new device offers, so both pair on one connection.
  - Tests `Pairing_ViaTracker_DeviceEnrolled` and `Pairing_Invite_TrackerUrlFormat` (desktop + browser), red-checked (the sides in
    different rooms: never meet; the URL dropped from the bytes: both fail).
  - Asked for by Lore (SpawnGen desktop app as owner, browser Studio joining by QR).
- `SwarmCoordinator.DefaultLeaseDuration` (6 s) and a constructor without a lease duration that uses it. 6 s is measured (PLAN-Swarm
  item 3): a browser coordinator in a hidden tab held it for 10 minutes with no lapse, and a desktop crash fails over in about 9 s.
  Test `Lease_DefaultDuration_SixSeconds_ElectsAndFailsOver`, red-checked.

## 0.2.8 (2026-11-30)

Additive; interoperates with 0.2.x. On SpawnDev.RTC 2.5.3.

- **Persistent device keys.** `SwarmKey.ExportPrivateKeyAsync()` returns the PKCS#8 private key of a key generated with
  `extractable: true`, and `SwarmKey.FromPrivateKeyAsync(crypto, pkcs8, rawPublicKey)` restores it as a signing key. The restore
  signs a probe and verifies it under the public key, so a private key paired with the wrong public key is refused with
  `ArgumentException` instead of producing signatures every peer rejects. Before this a process could only enrol a fresh key
  each run (Data, SpawnDev.AI multi-machine Hive gate). Test `Keys_PrivateKey_ExportImportRoundTrip` (desktop + browser),
  red-checked both ways (match check removed; private bytes ignored).

## 0.2.7 (2026-11-30)

On SpawnDev.RTC 2.5.3 (SpawnDev.SIPSorcery 10.0.14). Interoperates with 0.2.0 to 0.2.6.

- **The real cause of 0.2.6's slow desktop sessions was in the fork's DTLS receive**, which polled with a 25 ms sleep, not the SCTP
  burst settings. Default settings now move 6.6 MB/s on desktop (was 0.23). Idle round trips dropped from ~59 ms to under 10 ms, so
  heartbeats, leases and requests answer faster too. `X_SctpMaxBurst` tuning is no longer needed for speed (512/1 ms still adds
  headroom: 16.8 MB/s). See PLAN-Swarm open item 2b.

## 0.2.6 (2026-11-30)

- **`SwarmLink.ConnectAsync(..., rtcConfig:)`**: the peer connections' config for both ends. On desktop, SIPSorcery's SCTP
  sender sends at most `X_SctpMaxBurst` chunks (default 4 x ~1300 B) per `X_SctpBurstPeriodMilliseconds` (default 50) when no
  SACK wakes it, so a Swarm session moved about 0.2 MB/s (Lore: a 32 MB slice took 5 min 51 s).
  - Measured on GATEGAMER (desktop lane, in process, 256 KB bulk messages): default 0.23 MB/s; 64/10 ms 4.4-4.9 MB/s; 128/5 ms
    7.9 MB/s; 256/2 ms 10.5 MB/s; 512/1 ms 12.4 MB/s. Only the sender's setting matters.
  - `SwarmConnector` already took a config, so LAN deployments can tune it. The browser's native stack is unaffected.
  - The real fix, congestion control in the SIPSorcery fork, is an open item in SpawnDev.RTC.
- **`Bench_BulkThroughput`** (both lanes): measures default and tuned bulk throughput and requires 2 MB/s tuned. Red check: with
  the sending end ignoring the config, it falls to 0.25 MB/s and fails.

## 0.2.5 (2026-11-30)

On SpawnDev.RTC 2.5.2 and SpawnDev.SpawnJS.Cryptography 2.1.6. Interoperates with 0.2.0 to 0.2.4.

Forward compatibility for the wires built on Swarm (Hive 0x400, SpawnDev.AI 0x100, SpawnGen 0x200). Today a new field, kind
or message type in any of them closes the session in a mixed-version hive (Seven, Data and Lore, 2026-11-30):
- **`CanonicalWriter.Extensions` / `CanonicalReader.Extensions(maxCount, maxBytes)`**: a list of (u16 tag, bytes) written as the
  LAST field of a message, before End(). Receivers take the tags they know and skip the rest. Tags must be strictly ascending
  with no duplicates, so the encoding stays unique if a message is ever signed. Count and total bytes are bounded (default 32 /
  64 KiB). Values are slices of the input.
- **`CanonicalReader.BytesSlice()`**: a byte string as a slice of the input, with no copy (`Bytes()` copies).
- **`SwarmSession.ReserveRange(first, last)`**: an unregistered type inside a reserved range is dropped and counted
  (`IgnoredMessages`) instead of closing the session. The sender must still be a current member. Unknown types outside every
  reserved range still close it.

Tests `Canonical_Extensions_RoundTripAndUnknownSkipped`, `Canonical_Extensions_OrderAndBoundsEnforced`,
`Session_ReservedRange_UnknownTypeIgnored`. Red checks: six mutations (order and bounds on each side, copies instead of
slices, the reserved range ignored), each fails its test.

## 0.2.4 (2026-11-30)

On SpawnDev.RTC 2.5.2 and SpawnDev.SpawnJS.Cryptography 2.1.6. Interoperates with 0.2.0 to 0.2.3.

- **SpawnJS.Cryptography 2.1.6** (Data): WebCrypto Ed25519 support is decided by one explicit probe, so a malformed key from a
  peer can no longer flip the whole process to managed keys, and every later device key keeps the browser's protection.
  Malformed SPKI/PKCS8 keys throw the same CryptographicException on desktop and in the browser. Found from the Ed25519
  browser probe in PLAN-Swarm open item 2.
- **`SwarmKey.VerifyAsync(crypto, rawKey, ...)` returns false, never throws, for a key that cannot be imported.** Signer keys
  come from peers. On 2026-11-30 neither Chrome nor desktop refused any 32 well-encoded bytes at import, so the catch is a
  defence. The test `Keys_UnimportablePublicKey_VerifiesFalse` checks that off-curve and non-canonical keys verify false and
  never throw on both platforms. 2.1.6 no longer turns an internal verify error into "invalid", so a throw there was possible.

## 0.2.3 (2026-11-30)

On SpawnDev.RTC 2.5.2. Interoperates with 0.2.0 to 0.2.2 (same handshake version).

- **`SwarmLink.ConnectAsync`**: two devices connected in one process over real RTC (real DTLS, data channels and handshake), with
  a session on each side, created but not started, for tests of anything built on Swarm sessions (Lore, for SpawnGen's M4 gate).
  Channels are wrapped as they open, so early messages are kept, and both handshakes run at once. An optional factory sets
  init-only session options. Data channels that don't open in time throw with each connection's state. The Swarm suite's own
  session and coordinator tests now connect through it. Tests `SwarmLink_ConnectsAuthenticatedPair`,
  `SwarmLink_UnenrolledDevice_Throws`.
- **The coordinator also renews on peers' heartbeats.** Measured: a coordinator in a background tab held an L = 6 s lease for
  10 minutes, but its throttled ticks rounded each 2 s renewal up to the next tick: renewals were 2970 ms apart (median), worst
  5176 ms, with as little as 1809 ms of lease left. One lost renewal would have lapsed it. Heartbeats arrive as network events
  about every second even in a hidden tab, so the renew check now runs on each one as well as on the tick (one renewal when both
  see it due). Test `Lease_StarvedTick_RenewedByPeerHeartbeats`.
- Correction to 0.2.2's notes: a second 10-minute hidden-tab run measured a worst gap between ping answers of 2609 ms (the first
  run's 2074 ms was not the worst case), so 3 heartbeat beats leave only ~1.15x margin for browser peers. Keep 6 where browsers
  may be.

## 0.2.2 (2026-11-30)

On SpawnDev.RTC 2.5.2. Interoperates with 0.2.0 and 0.2.1 (same handshake version).

- **Heartbeat echo.** A session answers each heartbeat it receives at once with a marked heartbeat, and never answers a marked
  one. A background browser tab throttles its timers (1 s timer: worst gap 2.97 s over 10 hidden minutes, a dedicated Worker's
  timer 2.81 s) but still handles network events promptly (worst gap between its answers to the peer's pings 2.07 s, round trip
  25 ms median; PMT `Bench.HiddenTabTimers` with `PMT_BENCH=1`, one machine, Chrome 158). Wire-compatible: 0.2.0 / 0.2.1 check
  only a heartbeat id's length, so they take an echo as an ordinary heartbeat and never send one. The default stays 6 beats
  while non-echoing peers may be present. Echoes are capped at one per half heartbeat interval per session (Data's review: the
  peer must not decide how often this side transmits). Tests `Session_TimerStarvedPeer_EchoesKeepOpen`,
  `Session_HeartbeatFlood_EchoesCapped`.
- Crash detection measured on a clean build: 6.98 s median at the default 6 beats, 3.97 s at 3 beats (`DemoConsole
  bench-reconnect`, `SWARM_BENCH_BEATS`).

- **`SwarmConnector.HeartbeatInterval` and `SwarmConnector.MissedBeatsBeforeClose`**, passed to every session the connector
  creates. The session's settings are init-only and the connector creates the sessions, so a connector user could not change
  them: "a desktop-only hive sets 3 beats" was not possible. Test `Connector_HeartbeatSettings_ReachSessions`.

## 0.2.1 (2026-11-29)

On SpawnDev.RTC 2.5.2. Interoperates with 0.2.0 (same handshake version).

- **Connector sessions survive tracker re-announces.** A session closed `ChannelClosed` about one re-announce interval after it
  came up (27 s browser, 64 s desktop, 30 s interval) while a second session to the same peer replaced it: SpawnDev.RTC let a
  re-announce's fresh offer displace an established connection (fixed in RTC 2.5.2). Test
  `Connector_LongLivedSession_StaysSingleAndOpen` (25 s over 5 s re-announces, both lanes; red with RTC's fix reverted).
- **`SwarmConnector` closes a session's peer connection when the session closes** (PeerUnresponsive, revoked, closed), so the
  peer can reconnect at once: RTC now keeps a connected connection against duplicate offers.

## 0.2.0 (2026-11-29)

Gate on GATEGAMER: 152 of 152 (75 browser, 75 desktop, 2 build). Data's Hive request-failover gate on 0.2.0-local.2: 20/20 on two
runs; a serving peer killed mid-stream was detected in 6.0 / 6.6 s and the caller's one stream matched the direct greedy text.

**Breaking: does not interoperate with 0.1.0.** The handshake version is now 2, because 0.1.0 treats a heartbeat frame as a Seq
violation. 0.1.0 and 0.2.0 peers refuse each other at the handshake (`VersionTooOld`): every member of a hive upgrades together.

- **Session heartbeat.** Every session sends a heartbeat on swarm-ctl every `HeartbeatInterval` (1 s); any frame from the peer, on
  either channel, counts as a sign of life; silence for `MissedBeatsBeforeClose` (6) intervals closes the session
  `PeerUnresponsive`. A crashed desktop peer is detected in ~6 s (measured, peer process killed) instead of ICE's ~17.5 s. The
  default of 6 comes from a measured background Chrome tab with a live session (1 s timers ran at ~2 s, gaps up to 3.4 s); a
  desktop-only hive can set 3 for ~4 s.
- **Relaying for a partial mesh** (`SwarmRelayer`, `SwarmRelayEnvelope`, service type 17): origin-signed relays, per-origin rate cap,
  seen window (`W >= S`), skew window, flooding with `MaxHops`; a bad signature closes the forwarder's session, an unknown origin is
  dropped and starts a bounded registry sync (`RegistrySync`, type 18). Reviewed by Data.
- **Leases through relays** (`SwarmCoordinator.UseRelay`): a relayed lease is timed as already `AgeMs + Hops x hopMargin` old and gets
  one renewal period of "renewal pending"; configurations breaking the L/3 bound are refused.
- **One role table for Swarm's service types** (`SwarmServiceTypes`); a service type without a row cannot be registered.
- **A failed handshake or pairing closes the whole peer connection** (after the Reject has left), not only swarm-ctl, which on
  desktop never reached the peer.
- On SpawnDev.SpawnJS.Cryptography 2.1.5 (non-extractable keys refuse export on desktop too). The package carries its README.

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
