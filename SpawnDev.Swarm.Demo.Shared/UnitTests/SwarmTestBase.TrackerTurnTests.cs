using SpawnDev.RTC;
using SpawnDev.RTC.Signaling;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Pairing;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>
    /// TURN credentials from the tracker (Lore, for SpawnGen on the SpawnDev hub). The test server's tracker issues them and gates a
    /// TURN server whose relayed address (203.0.113.1) this machine cannot reach, so a relay-only connection proves the whole path:
    /// credentials asked on the device's own announce socket, added to every new connection, relayed by the server.
    /// </summary>
    public abstract partial class SwarmTestBase
    {
        private static readonly RTCPeerConnectionConfig RelayOnly = new() { IceTransportPolicy = "relay" };

        private string NoTurnTrackerUrl => TrackerUrl.Replace("/announce", "/announce-noturn");

        /// <summary>
        /// The relay-only tests run on the desktop lane only. The test server's TURN server listens on loopback (binding every
        /// interface would raise firewall prompts on the test machines), and Chrome contacts a TURN server from a socket bound to the
        /// LAN interface, so its Allocate to 127.0.0.1 times out (Chrome: "701 TURN allocate request timed out" from 192.168.x.x;
        /// measured 2026-12-01). A browser against a real TURN host (the SpawnDev hub) is covered by WebTorrent's LiveHub tests.
        /// </summary>
        private static void RelayOnlyDesktopLane()
        {
            if (OperatingSystem.IsBrowser())
                throw new UnsupportedTestException("relay-only through the loopback test TURN server: Chrome's TURN socket is bound to the LAN interface, so it cannot reach 127.0.0.1 (desktop lane covers it)");
        }

        /// <summary>Merge ADDS the tracker's TURN entry to the app's ICE servers, keeps every other setting, and never changes the app's object.</summary>
        [TestMethod]
        public void TrackerTurn_Merge_AddsKeepsAndCopies()
        {
            var stun = new RTCIceServerConfig { Urls = new[] { "stun:stun.example.test:3478" } };
            var app = new RTCPeerConnectionConfig { IceServers = new[] { stun }, IceTransportPolicy = "relay", X_SctpMaxBurst = 64 };
            var creds = new TrackerTurnCredentials(new[] { "turn:hub.example.test:3478?transport=udp" }, "123:abc", "secret", 600, DateTimeOffset.UtcNow.AddMinutes(10));
            var merged = TrackerTurn.Merge(app, creds)!;
            Expect(!ReferenceEquals(merged, app), "Merge returned the app's own object");
            Expect(merged.IceServers!.Length == 2 && merged.IceServers[0] == stun, "the app's STUN entry was not kept first");
            Expect(merged.IceServers[1].Urls[0] == creds.Urls[0] && merged.IceServers[1].Username == creds.Username && merged.IceServers[1].Credential == creds.Credential, "the TURN entry is wrong");
            Expect(merged.IceTransportPolicy == "relay" && merged.X_SctpMaxBurst == 64, "Merge lost the app's other settings");
            Expect(app.IceServers.Length == 1, "Merge changed the app's ICE servers");
            Expect(TrackerTurn.Merge(app, null) == app && TrackerTurn.Merge(null, creds)!.IceServers!.Length == 1, "Merge without credentials or without an app config is wrong");
        }

        /// <summary>
        /// A relay candidate is gathered with the tracker's credentials, on THIS lane (in the browser: Chrome's own TURN client
        /// against SpawnDev's TurnServer). The base the session tests need; on failure it reports the platform's ICE candidate
        /// errors, which name the TURN URL and the reason.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task TrackerTurn_RelayCandidateGathered()
        {
            RelayOnlyDesktopLane();
            var room = RoomKey.FromBytes(System.Security.Cryptography.RandomNumberGenerator.GetBytes(20));
            await using var client = new TrackerSignalingClient(TrackerUrl, System.Security.Cryptography.RandomNumberGenerator.GetBytes(20), TrackerSocketOptions);
            await client.AnnounceAsync(room, new AnnounceOptions { Event = "started", NumWant = 0 });
            var creds = await client.RequestTurnCredentialsAsync();
            using var pc = RTCPeerConnectionFactory.Create(TrackerTurn.Merge(RelayOnly, creds));
            var errors = new List<string>();
            pc.OnIceCandidateError += e => { lock (errors) errors.Add($"{e.Url} {e.ErrorCode} {e.ErrorText} ({e.Address}:{e.Port})"); };
            var complete = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            pc.OnIceGatheringStateChange += st => { if (st == "complete") complete.TrySetResult(); };
            pc.CreateDataChannel("turn-probe");
            var offer = await pc.CreateOffer();
            await pc.SetLocalDescription(offer);
            if (pc.IceGatheringState == "complete") complete.TrySetResult();
            await Task.WhenAny(complete.Task, Task.Delay(20_000));
            var sdp = pc.LocalDescription?.Sdp ?? "";
            var relay = sdp.Split('\n').Where(l => l.Contains("a=candidate:") && l.Contains(" typ relay")).ToList();
            string Errors() { lock (errors) return string.Join(" | ", errors); }
            Expect(relay.Count > 0, $"no relay candidate with the tracker's TURN ({creds.Urls[0]}, gathering {pc.IceGatheringState}); ICE candidate errors: [{Errors()}]");
        }

        /// <summary>
        /// Two connectors with UseTrackerTurn and a RELAY-ONLY config get a session: their only candidates are relayed through the
        /// tracker-issued TURN server. Without the credentials (or without them on every connection) a relay-only peer has no
        /// candidate at all and never connects.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Connector_TrackerTurn_RelayOnly_SessionOpens()
        {
            RelayOnlyDesktopLane();
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var aUp = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var bUp = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var warnings = new List<string>();
            await using var ca = new SwarmConnector(Crypto, a, await PairedVerifierAsync(s, reg), TrackerUrl, RelayOnly)
            { ConfigureSocket = TrackerSocketOptions, UseTrackerTurn = true, OnSession = ses => { ses.Start(); aUp.TrySetResult(); return Task.CompletedTask; } };
            await using var cb = new SwarmConnector(Crypto, b, await PairedVerifierAsync(s, reg), TrackerUrl, RelayOnly)
            { ConfigureSocket = TrackerSocketOptions, UseTrackerTurn = true, OnSession = ses => { ses.Start(); bUp.TrySetResult(); return Task.CompletedTask; } };
            ca.TurnWarning += w => { lock (warnings) warnings.Add("A: " + w); };
            cb.TurnWarning += w => { lock (warnings) warnings.Add("B: " + w); };
            await ca.StartAsync();
            await cb.StartAsync();
            Expect(ca.TurnCredentials != null && cb.TurnCredentials != null, $"no TURN credentials from the tracker: {string.Join(" | ", warnings)}");
            var both = Task.WhenAll(aUp.Task, bUp.Task);
            Expect(await Task.WhenAny(both, Task.Delay(60_000)) == both, $"relay-only connectors got no session within 60 s (warnings: {string.Join(" | ", warnings)})");
        }

        /// <summary>A tracker that offers no TURN: UseTrackerTurn raises TurnWarning and the connectors still connect (directly).</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Connector_TrackerTurn_NotOffered_WarnsAndConnects()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var aUp = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var bUp = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var warned = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var ca = new SwarmConnector(Crypto, a, await PairedVerifierAsync(s, reg), NoTurnTrackerUrl)
            { ConfigureSocket = TrackerSocketOptions, UseTrackerTurn = true, OnSession = ses => { ses.Start(); aUp.TrySetResult(); return Task.CompletedTask; } };
            await using var cb = new SwarmConnector(Crypto, b, await PairedVerifierAsync(s, reg), NoTurnTrackerUrl)
            { ConfigureSocket = TrackerSocketOptions, UseTrackerTurn = true, OnSession = ses => { ses.Start(); bUp.TrySetResult(); return Task.CompletedTask; } };
            ca.TurnWarning += w => warned.TrySetResult(w);
            await ca.StartAsync();
            await cb.StartAsync();
            Expect(warned.Task.IsCompleted && ca.TurnCredentials == null, "no TurnWarning from a tracker that offers no TURN");
            var both = Task.WhenAll(aUp.Task, bUp.Task);
            Expect(await Task.WhenAny(both, Task.Delay(60_000)) == both, "the connectors did not connect without TURN");
        }

        /// <summary>Pairing through the tracker with useTrackerTurn and a relay-only config: the device is enrolled over the relay.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Pairing_ViaTracker_TrackerTurn_RelayOnly_Enrolled()
        {
            RelayOnlyDesktopLane();
            var o = await NewOwnerAsync();
            var invite = o.Host.CreateInvite(TimeSpan.FromSeconds(60), TrackerUrl);
            var phone = await SwarmKey.GenerateAsync(Crypto);
            var guestCode = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var host = o.Host.ListenAsync(invite, async p => p.ShortCode == await guestCode.Task, RelayOnly, TrackerSocketOptions, useTrackerTurn: true);
            var guest = PairingGuest.JoinViaTrackerAsync(Crypto, invite, phone, "phone", c => guestCode.TrySetResult(c), RelayOnly, TrackerSocketOptions,
                TimeSpan.FromSeconds(60), useTrackerTurn: true);
            var (hr, (gr, gv)) = (await host, await guest);
            Expect(hr.Succeeded && gr.Succeeded, $"relay-only pairing: host {hr.Outcome} ({hr.Detail}), guest {gr.Outcome} ({gr.Detail})");
            Expect(gv!.Current!.HasRole(phone.PublicKey, SwarmRole.Worker), "the new device is not listed");
        }
    }
}
