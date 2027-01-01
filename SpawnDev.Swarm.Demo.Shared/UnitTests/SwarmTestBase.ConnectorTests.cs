using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>SwarmConnector through the test server's real WebTorrent-protocol tracker (wss://.../announce).</summary>
    public abstract partial class SwarmTestBase
    {
        /// <summary>The tracker this lane signals through.</summary>
        protected abstract string TrackerUrl { get; }

        /// <summary>The tracker socket's options on this lane (the desktop lane pins the test server's certificate).</summary>
        protected virtual Action<System.Net.WebSockets.ClientWebSocketOptions>? TrackerSocketOptions => null;

        /// <summary>
        /// Two connected devices stay connected: over 25 s, past several of the test tracker's 5 s re-announces, each side keeps
        /// exactly ONE session to the other and it never closes. Found by the hidden-tab bench (2026-11-29): the first session
        /// closed ChannelClosed ~27 s after it came up while a second one to the same peer took over, so anything holding the
        /// first session (Hive's binding) would lose it. No test held a connector session that long.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Connector_LongLivedSession_StaysSingleAndOpen()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var aSessions = new List<SwarmSession>(); var bSessions = new List<SwarmSession>();
            var events = new List<string>();
            var started = DateTime.UtcNow;
            void Log(string e) { lock (events) events.Add($"{(DateTime.UtcNow - started).TotalSeconds:F1}s {e}"); }
            Func<SwarmSession, Task> Track(string who, List<SwarmSession> list) => ses =>
            {
                ses.Start();
                int n; lock (list) { list.Add(ses); n = list.Count; }
                Log($"{who} session #{n} up");
                _ = ses.Closed.ContinueWith(t => Log($"{who} session #{n} closed {t.Result} {ses.CloseDetail}"));
                return Task.CompletedTask;
            };
            await using var ca = new SwarmConnector(Crypto, a, await PairedVerifierAsync(s, reg), TrackerUrl) { ConfigureSocket = TrackerSocketOptions, OnSession = Track("A", aSessions) };
            await using var cb = new SwarmConnector(Crypto, b, await PairedVerifierAsync(s, reg), TrackerUrl) { ConfigureSocket = TrackerSocketOptions, OnSession = Track("B", bSessions) };
            await ca.StartAsync();
            await cb.StartAsync();
            await WaitForAsync(() => { lock (aSessions) lock (bSessions) return aSessions.Count > 0 && bSessions.Count > 0; }, 45000, "both sessions");
            await Task.Delay(TimeSpan.FromSeconds(25));
            string Timeline() { lock (events) return string.Join(" | ", events); }
            lock (aSessions) lock (bSessions)
            {
                Expect(aSessions.Count == 1 && bSessions.Count == 1, $"expected one session per side, got A {aSessions.Count}, B {bSessions.Count}: {Timeline()}");
                Expect(!aSessions[0].Closed.IsCompleted && !bSessions[0].Closed.IsCompleted, $"the session closed: {Timeline()}");
            }
        }

        /// <summary>
        /// The connector's heartbeat settings reach the sessions it creates, and they work: B's peer A goes silent (A's heartbeats
        /// suppressed) and B, set to 3 beats of 400 ms, closes PeerUnresponsive in about 1.2 s, not the default 6 s. Before the
        /// connector had these settings, a connector user (every real app) could not change them from the defaults.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Connector_HeartbeatSettings_ReachSessions()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var aSession = new TaskCompletionSource<SwarmSession>(TaskCreationOptions.RunContinuationsAsynchronously);
            var bSession = new TaskCompletionSource<SwarmSession>(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var ca = new SwarmConnector(Crypto, a, await PairedVerifierAsync(s, reg), TrackerUrl)
            {
                ConfigureSocket = TrackerSocketOptions,
                OnSession = ses => { ses.SuppressHeartbeat = true; ses.Start(); aSession.TrySetResult(ses); return Task.CompletedTask; },
            };
            await using var cb = new SwarmConnector(Crypto, b, await PairedVerifierAsync(s, reg), TrackerUrl)
            {
                ConfigureSocket = TrackerSocketOptions,
                HeartbeatInterval = TimeSpan.FromMilliseconds(400),
                MissedBeatsBeforeClose = 3,
                OnSession = ses => { ses.Start(); bSession.TrySetResult(ses); return Task.CompletedTask; },
            };
            await ca.StartAsync();
            await cb.StartAsync();
            await Within(aSession.Task, 45000, "A's session");
            var sb = await Within(bSession.Task, 45000, "B's session");
            Expect(sb.HeartbeatInterval == TimeSpan.FromMilliseconds(400) && sb.MissedBeatsBeforeClose == 3,
                $"B's session has interval {sb.HeartbeatInterval.TotalMilliseconds} ms, {sb.MissedBeatsBeforeClose} beats; the connector set 400 ms, 3");
            var reason = await Within(sb.Closed, 5000, "B closing its silent peer (3 x 400 ms; the default would take 6 s)");
            Expect(reason == SwarmCloseReason.PeerUnresponsive, $"B closed {reason} {sb.CloseDetail}, expected PeerUnresponsive");
        }

        /// <summary>
        /// The whole way of a page that was closed: A goes silent and its socket to the tracker ends, the tracker tells B, and B closes the session after about
        /// two beats. With six it takes more than five seconds. Then A's tracker client ends while A is there: B keeps the session.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Connector_TrackerLosesAPeer_OnlyASilentOneIsClosed()
        {
            foreach (var silent in new[] { true, false })
            {
                var s = await NewSwarmAsync();
                var a = await SwarmKey.GenerateAsync(Crypto);
                var b = await SwarmKey.GenerateAsync(Crypto);
                var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
                var aSession = new TaskCompletionSource<SwarmSession>(TaskCreationOptions.RunContinuationsAsynchronously);
                var bSession = new TaskCompletionSource<SwarmSession>(TaskCreationOptions.RunContinuationsAsynchronously);
                await using var ca = new SwarmConnector(Crypto, a, await PairedVerifierAsync(s, reg), TrackerUrl)
                {
                    ConfigureSocket = TrackerSocketOptions,
                    OnSession = ses => { ses.Start(); aSession.TrySetResult(ses); return Task.CompletedTask; },
                };
                await using var cb = new SwarmConnector(Crypto, b, await PairedVerifierAsync(s, reg), TrackerUrl)
                {
                    ConfigureSocket = TrackerSocketOptions,
                    OnSession = ses => { ses.Start(); bSession.TrySetResult(ses); return Task.CompletedTask; },
                };
                await ca.StartAsync();
                await cb.StartAsync();
                var sa = await Within(aSession.Task, 45000, "A's session");
                var sb = await Within(bSession.Task, 45000, "B's session");
                await Task.Delay(1500);
                sa.SuppressHeartbeat = silent;
                var sw = System.Diagnostics.Stopwatch.StartNew();
                await ca.Client!.DisposeAsync();
                if (silent)
                {
                    var reason = await Within(sb.Closed, 15000, "B closing the silent peer");
                    Expect(reason == SwarmCloseReason.PeerUnresponsive && sw.Elapsed < TimeSpan.FromSeconds(4.5), $"B closed {reason} after {sw.ElapsedMilliseconds} ms ({sb.CloseDetail}); expected PeerUnresponsive after about 2 s");
                }
                else
                {
                    await Task.Delay(5000);
                    Expect(!sb.Closed.IsCompleted, $"B closed a peer that is there: {sb.CloseDetail}");
                }
            }
        }

        /// <summary>Two enrolled devices meet through the tracker; each gets one authenticated session for the other, and a message crosses.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Connector_TwoDevices_GetSessions()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var aSession = new TaskCompletionSource<SwarmSession>(TaskCreationOptions.RunContinuationsAsynchronously);
            var bSession = new TaskCompletionSource<SwarmSession>(TaskCreationOptions.RunContinuationsAsynchronously);
            var bGot = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            var failures = new List<string>();
            await using var ca = new SwarmConnector(Crypto, a, await PairedVerifierAsync(s, reg), TrackerUrl)
            {
                ConfigureSocket = TrackerSocketOptions,
                OnSession = ses => { ses.Start(); aSession.TrySetResult(ses); return Task.CompletedTask; },
            };
            await using var cb = new SwarmConnector(Crypto, b, await PairedVerifierAsync(s, reg), TrackerUrl)
            {
                ConfigureSocket = TrackerSocketOptions,
                OnSession = ses => { ses.Register(0x164, SwarmRole.Worker, m => { bGot.TrySetResult(m.Payload); return Task.CompletedTask; }); ses.Start(); bSession.TrySetResult(ses); return Task.CompletedTask; },
            };
            ca.OnHandshakeFailed += r => { lock (failures) failures.Add($"A: {r.Failure} {r.Detail}"); };
            cb.OnHandshakeFailed += r => { lock (failures) failures.Add($"B: {r.Failure} {r.Detail}"); };
            await ca.StartAsync();
            await cb.StartAsync();
            var sa = await Within(aSession.Task, 45000, $"A's session (failures: {string.Join(" | ", failures)})");
            var sb = await Within(bSession.Task, 45000, $"B's session (failures: {string.Join(" | ", failures)})");
            Expect(sa.PeerDevicePublicKey.AsSpan().SequenceEqual(b.PublicKey), "A's session is not with B");
            Expect(sb.PeerDevicePublicKey.AsSpan().SequenceEqual(a.PublicKey), "B's session is not with A");
            await sa.SendAsync(0x164, new byte[] { 7, 7, 7 });
            var got = await Within(bGot.Task, 15000, "the message from A");
            Expect(got.AsSpan().SequenceEqual(new byte[] { 7, 7, 7 }), "wrong payload");
        }

        /// <summary>A device that is not enrolled meets an enrolled one through the tracker; the enrolled side refuses it and no session is created.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Connector_UnenrolledDevice_Refused()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var stranger = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey) });
            var aFailed = new TaskCompletionSource<SwarmHandshakeResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            var aSessions = 0;
            await using var ca = new SwarmConnector(Crypto, a, await PairedVerifierAsync(s, reg), TrackerUrl)
            {
                ConfigureSocket = TrackerSocketOptions,
                OnSession = ses => { Interlocked.Increment(ref aSessions); return Task.CompletedTask; },
            };
            ca.OnHandshakeFailed += r => aFailed.TrySetResult(r);
            // The stranger holds the same (public) registry, so it reaches the same room and gets as far as the handshake.
            await using var cs = new SwarmConnector(Crypto, stranger, await PairedVerifierAsync(s, reg), TrackerUrl) { ConfigureSocket = TrackerSocketOptions };
            await ca.StartAsync();
            await cs.StartAsync();
            var r = await Within(aFailed.Task, 45000, "A to refuse the stranger");
            Expect(r.Failure == HandshakeFailure.PeerNotEnrolled, $"expected PeerNotEnrolled, got {r.Failure} ({r.Detail})");
            await Task.Delay(1000);
            Expect(aSessions == 0, $"A created {aSessions} session(s) for an unenrolled device");
        }
    }
}
