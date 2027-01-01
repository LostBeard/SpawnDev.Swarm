using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>What happens around a connection that is lost between two devices that both live.</summary>
    public abstract partial class SwarmTestBase
    {
        // This tracker asks for an announce every 10 minutes, so nothing here comes from the next regular one.
        private string SlowTrackerUrl => TrackerUrl.Replace("/announce", "/announce-slow");

        // A clock that moves only when the test says so.
        private sealed class StoppedClock : TimeProvider
        {
            private readonly object _lock = new();
            private readonly List<Alarm> _alarms = new();
            private long _now;

            public override long TimestampFrequency => TimeSpan.TicksPerSecond;
            public override long GetTimestamp() { lock (_lock) return _now; }

            public void Advance(TimeSpan by)
            {
                Alarm[] due;
                lock (_lock) { _now += by.Ticks; due = _alarms.Where(a => a.At <= _now).ToArray(); _alarms.RemoveAll(a => a.At <= _now); }
                foreach (var a in due) a.Ring();
            }

            public int Waiting { get { lock (_lock) return _alarms.Count; } }

            public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
            {
                var a = new Alarm(this, () => callback(state));
                a.Change(dueTime, period);
                return a;
            }

            private sealed class Alarm(StoppedClock clock, Action ring) : ITimer
            {
                public long At;
                public void Ring() => ring();
                public bool Change(TimeSpan dueTime, TimeSpan period)
                {
                    lock (clock._lock)
                    {
                        clock._alarms.Remove(this);
                        if (dueTime != Timeout.InfiniteTimeSpan) { At = clock._now + dueTime.Ticks; clock._alarms.Add(this); }
                    }
                    return true;
                }
                public void Dispose() { lock (clock._lock) clock._alarms.Remove(this); }
                public ValueTask DisposeAsync() { Dispose(); return default; }
            }
        }

        private async Task<(SwarmSession A, SwarmSession B, StoppedClock Clock, IDisposable Pair)> SessionsWithAStoppedClockAsync()
        {
            var clock = new StoppedClock();
            var p = await ConnectSessionsAsync(clockB: clock);
            p.A.SuppressHeartbeat = true; // A speaks only when the test says so
            p.A.Start(); p.B.Start();
            await WaitForAsync(() => clock.Waiting > 0, 5000, "B's heartbeat timer");
            return (p.A, p.B, clock, p);
        }

        // One round of B's heartbeat loop: the timer rings, and B waits for the next one or has closed.
        private async Task RoundAsync(StoppedClock clock, SwarmSession b, TimeSpan by)
        {
            clock.Advance(by);
            await WaitForAsync(() => clock.Waiting > 0 || b.Closed.IsCompleted, 5000, "B's next round");
        }

        /// <summary>
        /// A device that stood still itself (a page whose thread was busy for 8 s) has not heard its peer in that time, but what the peer sent is
        /// waiting. It must not close the session before it has looked. Before, whichever ran first decided: the timer or the messages.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_OwnStall_DoesNotEndTheSession()
        {
            var (a, b, clock, pair) = await SessionsWithAStoppedClockAsync();
            using var _ = pair;
            for (var stall = 1; stall <= 3; stall++)
            {
                await RoundAsync(clock, b, TimeSpan.FromSeconds(8));
                Expect(!b.Closed.IsCompleted, $"stall {stall}: B closed its living peer after standing still itself ({b.CloseDetail})");
                var heard = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
                void Heard() => heard.TrySetResult(0);
                b.HeartbeatReceived += Heard;
                a.SuppressHeartbeat = false; a.SendHeartbeatNow(); a.SuppressHeartbeat = true;
                await Within(heard.Task, 5000, "A's heartbeat");
                b.HeartbeatReceived -= Heard;
                for (var i = 0; i < 5; i++) await RoundAsync(clock, b, b.HeartbeatInterval);
                Expect(!b.Closed.IsCompleted, $"stall {stall}: B closed 5 s after it heard its peer ({b.CloseDetail})");
            }
        }

        /// <summary>When nothing was waiting after the stall, the peer is gone: the session ends one round later, however slow the timer is.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_OwnStall_SilentPeerIsStillNoticed()
        {
            var (_, b, clock, pair) = await SessionsWithAStoppedClockAsync();
            using var __ = pair;
            await RoundAsync(clock, b, TimeSpan.FromSeconds(8));
            await RoundAsync(clock, b, TimeSpan.FromSeconds(8));
            var reason = await Within(b.Closed, 5000, "B closing its silent peer");
            Expect(reason == SwarmCloseReason.PeerUnresponsive, $"expected PeerUnresponsive, got {reason} ({b.CloseDetail})");
        }

        /// <summary>
        /// Two living devices whose connection was lost find each other again within seconds. Before, both waited for the tracker's next regular
        /// announce: up to 120 s on the hub, 59 s in Worf's report of 2026-12-27.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Connector_LostSession_IsBackSoon()
        {
            var (ca, cb, aSessions, bSessions) = await TwoConnectorsAsync();
            await using var _ = ca; await using var __ = cb;
            var lost = bSessions[0];
            lock (aSessions) aSessions[0].SuppressHeartbeat = true; // B takes A for dead and closes the connection
            var reason = await Within(lost.Closed, 15000, "B losing A");
            Expect(reason == SwarmCloseReason.PeerUnresponsive, $"expected PeerUnresponsive, got {reason} ({lost.CloseDetail})");
            var sw = System.Diagnostics.Stopwatch.StartNew();
            await WaitForAsync(() => Count(aSessions) == 2 && Count(bSessions) == 2, 20000, "a new session on both sides");
            Console.WriteLine($"back after {sw.ElapsedMilliseconds} ms");
            await Task.Delay(3000);
            Expect(Count(aSessions) == 2 && Count(bSessions) == 2, $"one new session is enough: A has {Count(aSessions)}, B {Count(bSessions)}");
            Expect(!aSessions[1].Closed.IsCompleted && !bSessions[1].Closed.IsCompleted, "the new session did not last");
        }

        /// <summary>
        /// The tracker is away for longer than the search for a lost device lasts, and the first connection after it fails: they find each other all the
        /// same, without the next regular announce (10 minutes on this tracker). Found with a phone while the hub restarted, 2026-12-28.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Connector_LostWhileTheTrackerIsAway_IsBackSoon()
        {
            var id = Guid.NewGuid().ToString("N");
            var fail = 0; // the handshakes that still have to fail
            var after = new[] { TimeSpan.FromMilliseconds(100), TimeSpan.FromMilliseconds(500), TimeSpan.FromMilliseconds(1000) };
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var aSessions = new List<SwarmSession>(); var bSessions = new List<SwarmSession>();
            var failed = 0;
            async Task<SwarmConnector> StartAsync(SwarmKey key, List<SwarmSession> list, Func<Task>? beforeProof)
            {
                var c = new SwarmConnector(Crypto, key, await PairedVerifierAsync(s, reg), TrackerUrl.Replace("/announce", "/announce-away?id=" + id))
                {
                    ConfigureSocket = TrackerSocketOptions, FindAgainAfter = after, FindAgainPause = TimeSpan.FromMilliseconds(300), BeforeProof = beforeProof,
                    OnSession = ses => { ses.Start(); lock (list) list.Add(ses); return Task.CompletedTask; },
                };
                await c.StartAsync();
                return c;
            }
            await using var ca = await StartAsync(a, aSessions, () =>
            {
                if (Interlocked.Decrement(ref fail) < 0) return Task.CompletedTask;
                Interlocked.Increment(ref failed);
                throw new InvalidOperationException("the test lets this connection fail");
            });
            await using var cb = await StartAsync(b, bSessions, null);
            await WaitForAsync(() => Count(aSessions) == 1 && Count(bSessions) == 1, 30000, "both sessions");

            using (var away = new System.Net.WebSockets.ClientWebSocket())
            {
                TrackerSocketOptions?.Invoke(away.Options);
                await away.ConnectAsync(new Uri(TrackerUrl.Replace("/announce", $"/tracker-away?id={id}&ms=9000")), CancellationToken.None);
            }
            Volatile.Write(ref fail, 1);
            lock (aSessions) aSessions[0].SuppressHeartbeat = true; // B takes A for dead after 6 s, and both searches end while the tracker is away
            await Within(bSessions[0].Closed, 15000, "B losing A");
            await WaitForAsync(() => Volatile.Read(ref failed) == 1, 45000, "the first connection after the tracker is back");
            var sw = System.Diagnostics.Stopwatch.StartNew();
            await WaitForAsync(() => Count(aSessions) == 2 && Count(bSessions) == 2, 20000, "a new session on both sides after the failed one");
            Console.WriteLine($"back {sw.ElapsedMilliseconds} ms after the connection that failed");
        }

        /// <summary>
        /// The first connection of two devices fails: they try again within seconds, not with the next regular announce (10 minutes on this tracker). Before,
        /// only a device that had been connected was searched for.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Connector_FirstConnectionFails_NextOneComesSoon()
        {
            var fail = 1;
            var s = await NewSwarmAsync();
            var (a, b) = (await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto));
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var aSessions = new List<SwarmSession>(); var bSessions = new List<SwarmSession>();
            async Task<SwarmConnector> StartAsync(SwarmKey key, List<SwarmSession> list, Func<Task>? beforeProof)
            {
                var c = new SwarmConnector(Crypto, key, await PairedVerifierAsync(s, reg), TrackerUrl.Replace("/announce", "/announce-away?id=" + s.GetHashCode()))
                {
                    ConfigureSocket = TrackerSocketOptions, BeforeProof = beforeProof,
                    OnSession = ses => { ses.Start(); lock (list) list.Add(ses); return Task.CompletedTask; },
                };
                await c.StartAsync();
                return c;
            }
            var failed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var ca = await StartAsync(a, aSessions, () =>
            {
                if (Interlocked.Decrement(ref fail) < 0) return Task.CompletedTask;
                failed.TrySetResult();
                throw new InvalidOperationException("the test lets this connection fail");
            });
            await using var cb = await StartAsync(b, bSessions, null);
            await Within(failed.Task.ContinueWith(_ => true), 20000, "the first connection");
            var sw = System.Diagnostics.Stopwatch.StartNew();
            await WaitForAsync(() => Count(aSessions) == 1 && Count(bSessions) == 1, 30000, "sessions after the first connection failed");
            Console.WriteLine($"connected {sw.ElapsedMilliseconds} ms after the connection that failed");
        }

        /// <summary>
        /// A connection is made for each device that is there, and none for nobody. Every announce made five, whoever was there: on a small PC that took seconds, and all but
        /// one for each other device were thrown away (2026-12-29).
        /// </summary>
        [TestMethod(Timeout = 60000)]
        public async Task Connector_MakesNoConnectionsForNobody()
        {
            var s = await NewSwarmAsync();
            var keys = new[] { await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto) };
            var reg = await RegistryAsync(s, 1, keys.Select(k => Member(k.PublicKey)).ToArray());
            var connectors = new List<SwarmConnector>();
            var sessions = keys.Select(_ => new List<SwarmSession>()).ToArray();
            try
            {
                for (var i = 0; i < 3; i++)
                {
                    var mine = sessions[i];
                    var c = new SwarmConnector(Crypto, keys[i], await PairedVerifierAsync(s, reg), TrackerUrl.Replace("/announce", "/announce-away?id=" + s.GetHashCode()))
                    {
                        ConfigureSocket = TrackerSocketOptions, UseTrackerTurn = true,
                        OnSession = ses => { ses.Start(); lock (mine) mine.Add(ses); return Task.CompletedTask; },
                    };
                    connectors.Add(c);
                    await c.StartAsync();
                    if (i == 0) Expect(c.ConnectionsMade == 0, $"the first device made {c.ConnectionsMade} connections for nobody");
                    var n = i;
                    await WaitForAsync(() => sessions.Take(n + 1).All(l => Count(l) == n), 20000, $"{n + 1} devices that all have each other");
                }
                var made = string.Join(", ", connectors.Select(c => c.ConnectionsMade));
                Expect(connectors.Sum(c => c.ConnectionsMade) == 6, $"three devices have made {made} connections, two each are enough");
                Expect(connectors.All(c => c.Offers() == 0), "a device that has everybody would make offers with its next announce");
            }
            finally { foreach (var c in connectors) await c.DisposeAsync(); }
        }

        /// <summary>
        /// A device that was alone made no offers. It hears that others are there: it offers at once, not when it looks for missing devices later (here after a minute),
        /// and once only for the same number.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Connector_HearsOfMoreThanItOfferedFor_OffersAtOnce()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey) });
            await using var c = new SwarmConnector(Crypto, a, await PairedVerifierAsync(s, reg), SlowTrackerUrl) { ConfigureSocket = TrackerSocketOptions, UseTrackerTurn = true, LookAgainAfter = new[] { TimeSpan.FromMinutes(1) } };
            await c.StartAsync();
            await Task.Delay(1000); // the answer to its announce
            Expect(c.ConnectionsMade == 0, $"fixture: {c.ConnectionsMade} connections for nobody");
            var room = await SwarmConnector.RoomForHiveAsync(Crypto, s.HiveId);
            void Hears(int inTheRoom) => c.OnSwarmStats(room, new SpawnDev.RTC.Signaling.SignalingSwarmStats(0, inTheRoom, null));
            Hears(3);
            await WaitForAsync(() => c.ConnectionsMade == 2, 5000, "an offer for each of the two others");
            await Task.Delay(1500);
            Hears(3);
            await Task.Delay(1500);
            Expect(c.ConnectionsMade == 2, $"{c.ConnectionsMade} connections made for two others");
        }

        /// <summary>Three devices that start at the same moment have each other without the search for missing ones, six times.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Connector_ThreeStartTogether_FindEachOther()
        {
            async Task<string?> Round()
            {
                var s = await NewSwarmAsync();
                var keys = new[] { await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto) };
                var reg = await RegistryAsync(s, 1, keys.Select(k => Member(k.PublicKey)).ToArray());
                var sessions = keys.Select(_ => new List<SwarmSession>()).ToArray();
                var connectors = new List<SwarmConnector>();
                try
                {
                    for (var i = 0; i < 3; i++)
                    {
                        var mine = sessions[i];
                        connectors.Add(new SwarmConnector(Crypto, keys[i], await PairedVerifierAsync(s, reg), SlowTrackerUrl)
                        {
                            ConfigureSocket = TrackerSocketOptions, UseTrackerTurn = true, LookAgainAfter = new[] { TimeSpan.FromMinutes(1) },
                            OnSession = ses => { ses.Start(); lock (mine) mine.Add(ses); return Task.CompletedTask; },
                        });
                    }
                    await Task.WhenAll(connectors.Select(c => c.StartAsync()));
                    try { await WaitForAsync(() => sessions.All(l => Count(l) >= 2), 15000, "three devices that have each other"); return null; }
                    catch { return string.Join("/", sessions.Select(Count)); }
                }
                finally { foreach (var c in connectors) await c.DisposeAsync(); }
            }
            var bad = (await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => Round()))).OfType<string>().ToList();
            Expect(bad.Count == 0, $"{bad.Count} of 6 rounds without everybody (sessions of each device: {string.Join(", ", bad)})");
        }

        /// <summary>A session that one side closes on purpose stays closed: neither side hurries to make a new one.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Connector_ClosedSession_IsNotHurriedBack()
        {
            // Each looks for devices that are missing a while after its start: here within the wait below. That one is not missing.
            var (ca, cb, aSessions, bSessions) = await TwoConnectorsAsync(lookAgainAfter: 3.5);
            await using var _ = ca; await using var __ = cb;
            aSessions[0].Close();
            var reason = await Within(bSessions[0].Closed, 10000, "B hearing the goodbye");
            Expect(reason == SwarmCloseReason.RemoteClosed, $"expected RemoteClosed, got {reason}");
            await Task.Delay(5000);
            Expect(Count(aSessions) == 1 && Count(bSessions) == 1, $"a session came back: A has {Count(aSessions)}, B {Count(bSessions)}");
        }

        private static int Count(List<SwarmSession> sessions) { lock (sessions) return sessions.Count; }

        private async Task<(SwarmConnector A, SwarmConnector B, List<SwarmSession> ASessions, List<SwarmSession> BSessions)> TwoConnectorsAsync(double lookAgainAfter = 5)
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var aSessions = new List<SwarmSession>(); var bSessions = new List<SwarmSession>();
            Func<SwarmSession, Task> Keep(List<SwarmSession> list) => ses => { ses.Start(); lock (list) list.Add(ses); return Task.CompletedTask; };
            var look = new[] { TimeSpan.FromSeconds(lookAgainAfter), TimeSpan.FromSeconds(12), TimeSpan.FromSeconds(30) };
            var ca = new SwarmConnector(Crypto, a, await PairedVerifierAsync(s, reg), SlowTrackerUrl) { ConfigureSocket = TrackerSocketOptions, OnSession = Keep(aSessions), LookAgainAfter = look };
            var cb = new SwarmConnector(Crypto, b, await PairedVerifierAsync(s, reg), SlowTrackerUrl) { ConfigureSocket = TrackerSocketOptions, OnSession = Keep(bSessions), LookAgainAfter = look };
            await ca.StartAsync();
            await cb.StartAsync();
            await WaitForAsync(() => Count(aSessions) > 0 && Count(bSessions) > 0, 30000, "both sessions");
            return (ca, cb, aSessions, bSessions);
        }
    }
}
