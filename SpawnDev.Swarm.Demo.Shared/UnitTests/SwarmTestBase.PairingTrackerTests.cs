using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Pairing;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>
    /// Pairing through a tracker (0.2.9): the invite carries the tracker URL, and the owner and the new device meet in a room
    /// derived from the invite's token, before the new device is enrolled. Uses the test server's real tracker (ConnectorTests).
    /// </summary>
    public abstract partial class SwarmTestBase
    {
        /// <summary>
        /// The owner listens on the tracker, the new device scans the invite (through its QR bytes) and joins via the tracker:
        /// the 6-digit codes match, the device is enrolled on both sides, and its verifier is pinned to the owner's root.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Pairing_ViaTracker_DeviceEnrolled()
        {
            var o = await NewOwnerAsync();
            var invite = o.Host.CreateInvite(TimeSpan.FromSeconds(60), TrackerUrl); // the owner stops listening when it expires, inside the test timeout
            var scanned = PairingInvite.FromBytes(invite.ToBytes());
            Expect(scanned.TrackerUrl == TrackerUrl, $"the scanned invite's tracker URL is '{scanned.TrackerUrl}'");
            var phone = await SwarmKey.GenerateAsync(Crypto);
            var guestCode = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var host = o.Host.ListenAsync(invite, async p => p.ShortCode == await guestCode.Task && p.Label == "phone", configureSocket: TrackerSocketOptions);
            await Task.Delay(500); // the owner is in the room before the QR is shown
            var guest = PairingGuest.JoinViaTrackerAsync(Crypto, scanned, phone, "phone", c => guestCode.TrySetResult(c), configureSocket: TrackerSocketOptions, timeout: TimeSpan.FromSeconds(60));
            var (hr, (gr, gv)) = (await host, await guest);
            Expect(hr.Succeeded, $"host: {hr.Outcome} ({hr.Detail})");
            Expect(gr.Succeeded, $"guest: {gr.Outcome} ({gr.Detail})");
            Expect(hr.ShortCode == gr.ShortCode && hr.ShortCode!.Length == 6, $"codes differ or are not 6 digits: host {hr.ShortCode}, guest {gr.ShortCode}");
            Expect(gv!.Current!.HasRole(phone.PublicKey, Registry.SwarmRole.Worker), "the new device's registry does not list it");
            Expect(gv.PinnedRoot.AsSpan().SequenceEqual(o.Swarm.Root.PublicKey), "the new device pinned the wrong root");
            Expect(o.Verifier.Current!.HasRole(phone.PublicKey, Registry.SwarmRole.Worker), "the owner's registry was not updated");
        }

        /// <summary>
        /// The new device gets the message that lets it in although the owner's side closes the connection right after it (Worf,
        /// 2026-12-24, BrainSpawn on a busy PC: the owner's device said "enrolled", the new one ChannelClosed). A hive with a long
        /// registry, so that the message is still under way when the owner's side is done.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Pairing_ViaTracker_EnrollmentArrivesBeforeTheClose()
        {
            var s = await NewSwarmAsync();
            var members = new List<Registry.SwarmMember> { new(s.Root.PublicKey, Registry.SwarmRole.Owner, 100, "owner device", 1) };
            for (int i = 0; i < 1000; i++) members.Add(new(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32), Registry.SwarmRole.Worker, 10, new string('d', 120), 1));
            var v = await PairedVerifierAsync(s, await RegistryAsync(s, 1, members.ToArray()));
            var host = new PairingHost(Crypto, s.Root, v);
            var invite = host.CreateInvite(TimeSpan.FromSeconds(60), TrackerUrl);
            var phone = await SwarmKey.GenerateAsync(Crypto);
            var listen = host.ListenAsync(invite, _ => Task.FromResult(true), configureSocket: TrackerSocketOptions);
            await Task.Delay(500);
            var join = PairingGuest.JoinViaTrackerAsync(Crypto, invite, phone, "phone", configureSocket: TrackerSocketOptions, timeout: TimeSpan.FromSeconds(60));
            var (hr, (gr, gv)) = (await listen, await join);
            Expect(gr.Succeeded, $"guest: {gr.Outcome} ({gr.Detail}); host: {hr.Outcome} ({hr.Detail})");
            Expect(hr.Outcome == PairingOutcome.Enrolled && hr.Detail == "enrolled", $"host: {hr.Outcome} ({hr.Detail})");
            Expect(gv!.Current!.Members.Count == members.Count + 1, $"the new device's registry lists {gv.Current.Members.Count} devices");
        }

        /// <summary>
        /// Both sides end on the same answer: when the owner says no, the new device hears "Declined" and not just a closed connection; when
        /// the new device cannot use its enrollment (here: its invite carries another root), the owner hears that.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Pairing_ViaTracker_BothSidesHearTheReason()
        {
            var o = await NewOwnerAsync();
            async Task<(PairingResult Host, PairingResult Guest)> PairAsync(bool confirm, Func<PairingInvite, PairingInvite> scan)
            {
                var invite = o.Host.CreateInvite(TimeSpan.FromSeconds(45), TrackerUrl);
                var listen = o.Host.ListenAsync(invite, _ => Task.FromResult(confirm), configureSocket: TrackerSocketOptions);
                await Task.Delay(500);
                var join = PairingGuest.JoinViaTrackerAsync(Crypto, scan(invite), await SwarmKey.GenerateAsync(Crypto), "phone", configureSocket: TrackerSocketOptions, timeout: TimeSpan.FromSeconds(45));
                return (await listen, (await join).Result);
            }
            var (h, g) = await PairAsync(confirm: false, i => i);
            Expect(h.Outcome == PairingOutcome.Declined, $"host: {h.Outcome} ({h.Detail})");
            Expect(g.Outcome == PairingOutcome.PeerRejected && g.Detail == nameof(PairingOutcome.Declined), $"guest: {g.Outcome} ({g.Detail}), expected PeerRejected (Declined)");
            var other = await SwarmKey.GenerateAsync(Crypto);
            (h, g) = await PairAsync(confirm: true, i => i with { RootOwnerPublicKey = other.PublicKey });
            Expect(g.Outcome == PairingOutcome.RegistryRejected, $"guest: {g.Outcome} ({g.Detail}), expected RegistryRejected");
            Expect(h.Outcome == PairingOutcome.PeerRejected && h.Detail.Contains(nameof(PairingOutcome.RegistryRejected)), $"host: {h.Outcome} ({h.Detail}), expected PeerRejected with the reason");
        }

        /// <summary>
        /// An invite past its expiry (plus InviteClockSkew) fails at once with TokenExpired, not after the 2-minute search for an owner
        /// that stopped listening (Lore, 2026-12-07). One inside the skew still searches, and is cut off at the expiry with TokenExpired.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Pairing_ViaTracker_ExpiredInvite_FailsAtOnce()
        {
            var o = await NewOwnerAsync();
            var phone = await SwarmKey.GenerateAsync(Crypto);
            var expired = o.Host.CreateInvite(TimeSpan.FromSeconds(1), TrackerUrl) with { ExpiresAtUnixMs = DateTimeOffset.UtcNow.AddMinutes(-5).ToUnixTimeMilliseconds() };
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var (r, v) = await PairingGuest.JoinViaTrackerAsync(Crypto, expired, phone, "phone", configureSocket: TrackerSocketOptions);
            Expect(r.Outcome == PairingOutcome.TokenExpired && v == null && sw.Elapsed < TimeSpan.FromSeconds(5),
                $"an invite expired 5 min ago: {r.Outcome} ({r.Detail}) after {sw.Elapsed.TotalSeconds:0.0} s; expected TokenExpired at once");
            Expect(r.Detail.Contains("ask the owner for a new one"), $"the result does not tell the person what to do: {r.Detail}");

            // Just expired, inside the clock-skew allowance: it searches (nobody listens) and stops at the allowance, not at the
            // 2-minute default timeout.
            var justExpired = expired with { ExpiresAtUnixMs = DateTimeOffset.UtcNow.AddSeconds(-25).ToUnixTimeMilliseconds() };
            sw.Restart();
            (r, v) = await PairingGuest.JoinViaTrackerAsync(Crypto, justExpired, phone, "phone", configureSocket: TrackerSocketOptions);
            Expect(r.Outcome == PairingOutcome.TokenExpired && sw.Elapsed < TimeSpan.FromSeconds(20),
                $"an invite 25 s past expiry: {r.Outcome} ({r.Detail}) after {sw.Elapsed.TotalSeconds:0.0} s; expected TokenExpired within the 30 s skew");
        }

        /// <summary>
        /// The invite format: without a tracker URL it encodes exactly as before 0.2.9 (so older devices still read it); with one
        /// it round-trips; an unknown extension tag is skipped; a guest given an invite without a URL is refused with
        /// ArgumentException; and the pairing room depends on the token.
        /// </summary>
        [TestMethod]
        public async Task Pairing_Invite_TrackerUrlFormat()
        {
            var hive = new byte[32]; hive[0] = 1;
            var root = new byte[32]; root[0] = 2;
            var token = new byte[32]; token[0] = 3;
            var plain = new PairingInvite(hive, root, token, 1234567);
            var legacy = new CanonicalWriter().Tag(PairingTags.Invite).Bytes(hive).Bytes(root).Bytes(token).I64(1234567).ToArray();
            Expect(plain.ToBytes().AsSpan().SequenceEqual(legacy), "an invite without a tracker URL no longer encodes as before 0.2.9");
            Expect(PairingInvite.FromBytes(legacy).TrackerUrl == null, "a pre-0.2.9 invite decoded with a tracker URL");

            var withUrl = plain with { TrackerUrl = "wss://example.test:5590/announce" };
            Expect(PairingInvite.FromBytes(withUrl.ToBytes()).TrackerUrl == withUrl.TrackerUrl, "the tracker URL did not round-trip");

            var unknown = new CanonicalWriter().Tag(PairingTags.Invite).Bytes(hive).Bytes(root).Bytes(token).I64(1234567)
                .Extensions(new[] { new CanonicalExtension(PairingInvite.TrackerUrlTag, System.Text.Encoding.UTF8.GetBytes("ws://a/announce")), new CanonicalExtension(9, new byte[] { 1, 2 }) }).ToArray();
            Expect(PairingInvite.FromBytes(unknown).TrackerUrl == "ws://a/announce", "an unknown extension tag was not skipped");

            Exception? refused = null;
            try { await PairingGuest.JoinViaTrackerAsync(Crypto, plain, await SwarmKey.GenerateAsync(Crypto), "x"); } catch (Exception ex) { refused = ex; }
            Expect(refused is ArgumentException, $"joining via tracker with no URL gave {refused?.GetType().Name ?? "no exception"}");

            var other = (byte[])token.Clone(); other[1] = 9;
            var r1 = await PairingRendezvous.RoomForTokenAsync(Crypto, token);
            var r2 = await PairingRendezvous.RoomForTokenAsync(Crypto, other);
            Expect(!r1.Equals(r2), "two tokens gave the same pairing room");
        }
    }
}
