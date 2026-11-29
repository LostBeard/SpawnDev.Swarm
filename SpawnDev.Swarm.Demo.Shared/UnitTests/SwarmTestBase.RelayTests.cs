using System.Security.Cryptography;
using SpawnDev.Swarm.Coordination;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Relay;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>Relaying (PLAN-Swarm "Relaying", with Data's review a-c) over a REAL RTC partial mesh.</summary>
    public abstract partial class SwarmTestBase
    {
        private const ushort RelayTestType = 0x200;

        private sealed class RelayLog
        {
            public readonly List<SwarmRelayed> Delivered = new();
            public readonly List<RelayDecision> Dropped = new();
            public int Count(RelayDecision d) { lock (Dropped) return Dropped.Count(x => x == d); }
            public int Deliveries { get { lock (Delivered) return Delivered.Count; } }
        }

        private RelayLog AddRelayer(Node n, SwarmRelayOptions? options = null)
        {
            var log = new RelayLog();
            n.Relayer = new SwarmRelayer(Crypto, n.Key, n.Verifier, options);
            n.Relayer.OnDropped += (d, _) => { lock (log.Dropped) log.Dropped.Add(d); };
            n.Relayer.Register(RelayTestType, SwarmRole.Worker, m => { lock (log.Delivered) log.Delivered.Add(m); return Task.CompletedTask; });
            return log;
        }

        /// <summary>A line A - B - C (no A-C link): A's relay reaches B directly and C through B, once each, with the hop counted.</summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Relay_Line_DeliversOnceWithHops()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Worker, 1), ("B", SwarmRole.Worker, 1), ("C", SwarmRole.Worker, 1));
            var logs = h.Nodes.ToDictionary(n => n.Name, n => AddRelayer(n));
            await LinkAsync(h["A"], h["B"]);
            await LinkAsync(h["B"], h["C"]);
            await h["A"].Relayer!.PublishAsync(RelayTestType, new byte[] { 7 });
            await WaitForAsync(() => logs["B"].Deliveries == 1 && logs["C"].Deliveries == 1, 10000, "B and C to receive A's relay");
            await Task.Delay(500);
            Expect(logs["B"].Deliveries == 1 && logs["C"].Deliveries == 1, $"expected one delivery each, got B {logs["B"].Deliveries}, C {logs["C"].Deliveries}");
            Expect(logs["A"].Deliveries == 0, "A received its own relay");
            Expect(logs["B"].Delivered[0].Hops == 0 && logs["C"].Delivered[0].Hops == 1, $"hops: B {logs["B"].Delivered[0].Hops}, C {logs["C"].Delivered[0].Hops} (expected 0 and 1)");
            Expect(logs["C"].Delivered[0].Origin.AsSpan().SequenceEqual(h["A"].Key.PublicKey), "C sees the wrong origin");
        }

        /// <summary>A loop A - B - C - A: every member delivers A's relay exactly once and the flood stops (duplicates and A's own copy are dropped).</summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Relay_Loop_DeliversOnceAndStops()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Worker, 1), ("B", SwarmRole.Worker, 1), ("C", SwarmRole.Worker, 1));
            var logs = h.Nodes.ToDictionary(n => n.Name, n => AddRelayer(n));
            await LinkAsync(h["A"], h["B"]);
            await LinkAsync(h["B"], h["C"]);
            await LinkAsync(h["C"], h["A"]);
            await h["A"].Relayer!.PublishAsync(RelayTestType, new byte[] { 7 });
            await WaitForAsync(() => logs["B"].Deliveries >= 1 && logs["C"].Deliveries >= 1, 10000, "B and C to receive A's relay");
            await Task.Delay(1000);
            Expect(logs["B"].Deliveries == 1 && logs["C"].Deliveries == 1, $"expected one delivery each, got B {logs["B"].Deliveries}, C {logs["C"].Deliveries}");
            var dupOrOwn = logs.Values.Sum(l => l.Count(RelayDecision.Duplicate) + l.Count(RelayDecision.Own));
            Expect(dupOrOwn >= 1, "the loop never produced a duplicate or own copy, so the seen window was not exercised");
        }

        /// <summary>A relay with a broken origin signature closes the FORWARDER's session (it is broken or hostile).</summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Relay_BadSignature_ClosesForwarder()
        {
            using var h = await NewTestHiveAsync(("B", SwarmRole.Worker, 1), ("C", SwarmRole.Worker, 1));
            var logC = AddRelayer(h["C"]); AddRelayer(h["B"]);
            await LinkAsync(h["B"], h["C"]);
            var env = await SwarmRelayEnvelope.CreateSignedAsync(h["B"].Key, h.Swarm.HiveId, RandomNumberGenerator.GetBytes(16), DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), RelayTestType, new byte[] { 1 });
            var bad = env with { Signature = env.Signature.Select((x, i) => i == 0 ? (byte)(x ^ 1) : x).ToArray() };
            await h["B"].Sessions[0].SendServiceAsync(SwarmServiceTypes.Relay, bad.ToWire(), SwarmChannelKind.Control);
            var reason = await Within(h["C"].Sessions[0].Closed, 10000, "C to close B's session");
            Expect(reason == SwarmCloseReason.HandlerFailed && h["C"].Sessions[0].CloseDetail?.Contains("BadSignature") == true, $"expected HandlerFailed (BadSignature), got {reason} ({h["C"].Sessions[0].CloseDetail})");
            Expect(logC.Deliveries == 0, "a relay with a bad signature was delivered");
        }

        /// <summary>
        /// Data's review (a). A holds registry seq 2, where X is enrolled; B still holds seq 1. X's relay reaches B through A: B
        /// DROPS it (OriginUnknown) but keeps the A-B session, syncs the registry from A, and delivers X's next relay.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Relay_RegistrySkew_DropsSyncsKeepsSession()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Worker, 1), ("B", SwarmRole.Worker, 1));
            var logB = AddRelayer(h["B"]); AddRelayer(h["A"]);
            var adopted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            h["B"].Relayer!.OnRegistryAdopted += () => adopted.TrySetResult();
            await LinkAsync(h["A"], h["B"]); // both on seq 1, so the handshake does not sync them

            var xKey = await SwarmKey.GenerateAsync(Crypto);
            var reg2 = await RegistryAsync(h.Swarm, 2, h.Registry.Members.Append(new SwarmMember(xKey.PublicKey, SwarmRole.Worker, 1, "X", 1)).ToArray());
            Expect(await h["A"].Verifier.AcceptAsync(reg2.ToWire()) == RegistryDecision.Accepted, "A did not accept seq 2");
            var x = NewNode("X", xKey, await PairedVerifierAsync(h.Swarm, reg2), null);
            h.Nodes.Add(x);
            AddRelayer(x);
            await LinkAsync(x, h["A"]);

            await x.Relayer!.PublishAsync(RelayTestType, new byte[] { 1 });
            await WaitForAsync(() => logB.Count(RelayDecision.OriginUnknown) >= 1, 10000, "B to drop X's relay as OriginUnknown");
            await Within(adopted.Task.ContinueWith(_ => 0), 10000, "B to adopt seq 2 from A");
            Expect(h["B"].Verifier.Current?.Seq == 2, $"B holds seq {h["B"].Verifier.Current?.Seq}, expected 2");
            Expect(h["B"].Sessions.All(s => !s.Closed.IsCompleted), "B closed a session over an origin its registry did not know yet");
            Expect(logB.Deliveries == 0, "B delivered a relay from an origin it did not know");

            await x.Relayer!.PublishAsync(RelayTestType, new byte[] { 2 });
            await WaitForAsync(() => logB.Deliveries == 1, 10000, "B to deliver X's next relay after the sync");
        }

        /// <summary>
        /// Data's review of e0c5443. An unauthorized relay is never recorded as seen, so every flooded copy re-runs authorization.
        /// K = 20 copies of one unknown-origin relay reach B from A back to back: B drops each, but sends A exactly ONE registry
        /// offer (one in flight per neighbour, plus a cooldown), not one per copy.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Relay_UnknownOriginCopies_OneSyncPerNeighbour()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Worker, 1), ("B", SwarmRole.Worker, 1));
            var logB = AddRelayer(h["B"]); AddRelayer(h["A"]);
            await LinkAsync(h["A"], h["B"]);
            var xKey = await SwarmKey.GenerateAsync(Crypto);
            var reg2 = await RegistryAsync(h.Swarm, 2, h.Registry.Members.Append(new SwarmMember(xKey.PublicKey, SwarmRole.Worker, 1, "X", 1)).ToArray());
            Expect(await h["A"].Verifier.AcceptAsync(reg2.ToWire()) == RegistryDecision.Accepted, "A did not accept seq 2");
            var env = await SwarmRelayEnvelope.CreateSignedAsync(xKey, h.Swarm.HiveId, RandomNumberGenerator.GetBytes(16), DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), RelayTestType, new byte[] { 1 });
            var wire = env.ToWire();
            const int copies = 20;
            for (int i = 0; i < copies; i++) await h["A"].Sessions[0].SendServiceAsync(SwarmServiceTypes.Relay, wire, SwarmChannelKind.Control);
            // Wait until B has accounted for every copy: unknown-origin drops, then (after the sync) a delivery and duplicates.
            await WaitForAsync(() => logB.Count(RelayDecision.OriginUnknown) + logB.Deliveries + logB.Count(RelayDecision.Duplicate) == copies, 15000, "B to account for every copy");
            Expect(logB.Count(RelayDecision.OriginUnknown) >= 2, $"only {logB.Count(RelayDecision.OriginUnknown)} copies hit an unknown origin, so the bound was not exercised");
            Expect(h["B"].Relayer!.RegistryOffersSent == 1, $"B sent {h["B"].Relayer!.RegistryOffersSent} registry offers to its one neighbour for {logB.Count(RelayDecision.OriginUnknown)} unknown-origin copies; expected 1");
            Expect(h["B"].Sessions.All(s => !s.Closed.IsCompleted), "the copies closed B's session");
            Expect(logB.Deliveries <= 1, $"one relay was delivered {logB.Deliveries} times");
        }

        /// <summary>A relay issued outside the allowed clock skew S is dropped (not delivered, session kept).</summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Relay_OutsideSkew_Dropped()
        {
            using var h = await NewTestHiveAsync(("B", SwarmRole.Worker, 1), ("C", SwarmRole.Worker, 1));
            var logC = AddRelayer(h["C"]); AddRelayer(h["B"]);
            await LinkAsync(h["B"], h["C"]);
            var old = DateTimeOffset.UtcNow.AddMinutes(-10).ToUnixTimeMilliseconds();
            var env = await SwarmRelayEnvelope.CreateSignedAsync(h["B"].Key, h.Swarm.HiveId, RandomNumberGenerator.GetBytes(16), old, RelayTestType, new byte[] { 1 });
            await h["B"].Sessions[0].SendServiceAsync(SwarmServiceTypes.Relay, env.ToWire(), SwarmChannelKind.Control);
            await WaitForAsync(() => logC.Count(RelayDecision.OutsideSkew) == 1, 10000, "C to drop the stale relay");
            Expect(logC.Deliveries == 0, "a relay outside the skew window was delivered");
            Expect(!h["C"].Sessions[0].Closed.IsCompleted, "a stale (not hostile) relay closed the session");
        }

        /// <summary>The seen window must cover the skew window: W &lt; S is refused at construction.</summary>
        [TestMethod]
        public async Task Relay_WindowBelowSkew_Refused()
        {
            var s = await NewSwarmAsync();
            var k = await SwarmKey.GenerateAsync(Crypto);
            var v = await PairedVerifierAsync(s, await RegistryAsync(s, 1, new[] { Member(k.PublicKey) }));
            var refused = false;
            try { _ = new SwarmRelayer(Crypto, k, v, new SwarmRelayOptions { MaxSkew = TimeSpan.FromMinutes(5), SeenWindow = TimeSpan.FromMinutes(4) }); }
            catch (ArgumentException) { refused = true; }
            Expect(refused, "a relayer with SeenWindow < MaxSkew was created");
        }

        /// <summary>Data's review (c). An origin over its relay rate has the excess dropped before signature work; the session stays open.</summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Relay_OverRate_ExcessDropped()
        {
            using var h = await NewTestHiveAsync(("B", SwarmRole.Worker, 1), ("C", SwarmRole.Worker, 1));
            var logC = AddRelayer(h["C"], new SwarmRelayOptions { PerOriginRatePerSecond = 5, PerOriginBurst = 5 });
            AddRelayer(h["B"]);
            await LinkAsync(h["B"], h["C"]);
            const int sent = 50;
            for (int i = 0; i < sent; i++) await h["B"].Relayer!.PublishAsync(RelayTestType, new byte[] { (byte)i });
            await WaitForAsync(() => logC.Deliveries + logC.Count(RelayDecision.RateLimited) == sent, 15000, "C to account for every relay");
            Expect(logC.Count(RelayDecision.RateLimited) >= sent - 20, $"only {logC.Count(RelayDecision.RateLimited)} of {sent} were rate-limited (burst 5, rate 5/s)");
            Expect(!h["C"].Sessions[0].Closed.IsCompleted, "the rate cap closed the session");
        }

        /// <summary>
        /// A Worker originates a lease as a relay: the Coordinator that receives it drops it (OriginRoleTooLow, from the one role
        /// table, on the ORIGIN) and does not forward it, so it never reaches the far member.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Relay_WorkerOriginLease_RefusedAndNotForwarded()
        {
            using var h = await NewTestHiveAsync(("W", SwarmRole.Worker, 99), ("B", SwarmRole.Coordinator, 20), ("C", SwarmRole.Coordinator, 10));
            var logs = h.Nodes.ToDictionary(n => n.Name, n => AddRelayer(n));
            foreach (var n in h.Nodes) n.Coordinator.UseRelay(n.Relayer!, TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(100));
            await LinkAsync(h["W"], h["B"]);
            await LinkAsync(h["B"], h["C"]);
            var lease = await SwarmLease.CreateSignedAsync(h["W"].Key, h.Swarm.HiveId, 5, 0, h["W"].Key.PublicKey, (uint)Ms(TestLease));
            await h["W"].Relayer!.PublishAsync(SwarmServiceTypes.Lease, lease.ToWire());
            await WaitForAsync(() => logs["B"].Count(RelayDecision.OriginRoleTooLow) == 1, 10000, "B to drop the worker's lease");
            await Task.Delay(1000);
            Expect(logs["C"].Dropped.Count == 0 && h["C"].Coordinator.Term == 0, $"the worker's lease reached C (C drops [{string.Join(",", logs["C"].Dropped)}], term {h["C"].Coordinator.Term})");
            Expect(h["B"].Coordinator.Term == 0, "B adopted a worker's lease");
            Expect(h.Nodes.All(n => n.Sessions.All(s => !s.Closed.IsCompleted)), "a session closed over a refused (not hostile) relay");
        }

        /// <summary>A relay configuration whose worst-case hop margin and age reach a third of the lease is refused (Data's review b).</summary>
        [TestMethod]
        public async Task Lease_RelayConfigBreakingRenewalPeriod_Refused()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Coordinator, 1));
            AddRelayer(h["A"], new SwarmRelayOptions { MaxHops = 4 });
            var refused = false;
            // L = 2 s, renewal period ~667 ms: 4 x 100 ms + 300 ms = 700 ms is too much.
            try { h["A"].Coordinator.UseRelay(h["A"].Relayer!, TimeSpan.FromMilliseconds(100), TimeSpan.FromMilliseconds(300)); }
            catch (ArgumentException) { refused = true; }
            Expect(refused, "a relay configuration breaking the L/3 bound was accepted");
            h["A"].Coordinator.UseRelay(h["A"].Relayer!, TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(300)); // 500 ms: fine
        }

        /// <summary>
        /// Data's review (b). A line A - B - C with leases relayed, and B a slower forwarder than configured: it holds every relay
        /// 2.4 s, so C's copy arrives with about 0.5 s of a 3 s lease left and lapses about 0.5 s before the next renewal reaches it.
        /// C ranks above B, its only neighbour, so C is first in line and WOULD claim the moment the lease lapsed. The "renewal
        /// pending" grace (one renewal period for a relayed lease) must keep it following A, and nobody claims Term + 1 while A is
        /// alive. (A first version held 650 ms; it passed with the grace removed, so it proved nothing about the grace.)
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Lease_RelayedThroughSlowForwarder_NoFlap()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Coordinator, 30), ("B", SwarmRole.Coordinator, 20), ("C", SwarmRole.Coordinator, 25));
            // L = 3 s, renewal period 1 s. Configured bound: 2 hops x 100 ms + 750 ms = 950 ms < 1000 ms; B really holds 2.4 s.
            var lease = TimeSpan.FromSeconds(3);
            foreach (var n in h.Nodes)
            {
                n.Coordinator.Dispose();
                n.Coordinator = new SwarmCoordinator(Crypto, n.Key, n.Verifier, lease);
                var node = n;
                n.Coordinator.OnChanged += ch => { lock (node.Changes) node.Changes.Add(ch); };
                n.Coordinator.OnRejected += (d, _) => { lock (node.Rejections) node.Rejections.Add(d); };
                AddRelayer(n, new SwarmRelayOptions { MaxHops = 2 });
                n.Coordinator.UseRelay(n.Relayer!, TimeSpan.FromMilliseconds(100), TimeSpan.FromMilliseconds(750));
            }
            h["B"].Relayer!.ForwardDelay = TimeSpan.FromMilliseconds(2400);
            await LinkAsync(h["A"], h["B"]);
            await LinkAsync(h["B"], h["C"]);
            // A and B settle first; C starts after, so its first view of the lease is the slow relayed one.
            h["A"].Coordinator.Start(); h["B"].Coordinator.Start();
            await AgreeAsync(new[] { h["A"], h["B"] }, h["A"], 1, (int)(lease.TotalMilliseconds * 4), "A and B");
            h["C"].Coordinator.Start();
            await AgreeAsync(h.Nodes, h["A"], 1, (int)(lease.TotalMilliseconds * 3), "C through the slow forwarder");
            await Task.Delay(lease * 3);
            await AgreeAsync(h.Nodes, h["A"], 1, 100, "three lease durations later");
            Expect(!h["C"].Changes.Any(c => c.IsLocal) && !h["B"].Changes.Any(c => c.IsLocal), "a member behind the slow forwarder claimed the lease while A was alive");
        }
    }
}
