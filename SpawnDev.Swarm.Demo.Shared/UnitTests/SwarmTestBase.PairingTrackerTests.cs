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
