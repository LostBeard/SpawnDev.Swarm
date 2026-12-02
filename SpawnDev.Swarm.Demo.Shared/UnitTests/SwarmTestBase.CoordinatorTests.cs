using SpawnDev.RTC;
using SpawnDev.Swarm.Coordination;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>Term-and-lease coordination (PLAN-Swarm.md tests 10, 20, 21) over a REAL RTC mesh, every link handshaken.</summary>
    public abstract partial class SwarmTestBase
    {
        // Short enough to run several expiries in a test, long enough for a browser lane's timers.
        private static readonly TimeSpan TestLease = TimeSpan.FromSeconds(2);

        /// <summary>One member of a test hive: its key, verifier, coordinator, and the links it has.</summary>
        private sealed class Node : IDisposable
        {
            public required string Name { get; init; }
            public required SwarmKey Key { get; init; }
            public required RegistryVerifier Verifier { get; init; }
            public required SwarmCoordinator Coordinator { get; set; }
            /// <summary>When set, attached to every session LinkAsync makes (before the coordinator).</summary>
            public SpawnDev.Swarm.Relay.SwarmRelayer? Relayer { get; set; }
            public List<SwarmSession> Sessions { get; } = new();
            public List<IRTCPeerConnection> Pcs { get; } = new();
            public List<SwarmLeaseChange> Changes { get; } = new();
            public List<LeaseDecision> Rejections { get; } = new();
            public bool Killed;

            /// <summary>Simulates a killed process: the coordinator stops and every connection drops, with no goodbye.</summary>
            public void Kill()
            {
                Killed = true;
                Coordinator.Dispose();
                foreach (var pc in Pcs) { try { pc.Close(); } catch { } }
            }

            public void Dispose()
            {
                Coordinator.Dispose();
                foreach (var s in Sessions) s.Dispose();
                foreach (var pc in Pcs) { try { pc.Close(); } catch { } pc.Dispose(); }
            }
        }

        private sealed class TestHive : IDisposable
        {
            public required Swarm Swarm { get; init; }
            public required SwarmRegistry Registry { get; set; }
            public required List<Node> Nodes { get; init; }
            public Node this[string name] => Nodes.Single(n => n.Name == name);
            public void Dispose() { foreach (var n in Nodes) n.Dispose(); }
        }

        /// <summary>A shifted wall clock over the real monotonic clock: what a device with a wrong clock sees.</summary>
        private sealed class SkewedTime : TimeProvider
        {
            private readonly TimeSpan _skew;
            public SkewedTime(TimeSpan skew) => _skew = skew;
            public override DateTimeOffset GetUtcNow() => System.GetUtcNow() + _skew;
        }

        /// <summary>
        /// A hive of members (name, role, priority), each with its own verifier holding the same registry. Links are not made
        /// here (<see cref="LinkAsync"/>), so a test can start members apart and join them later.
        /// </summary>
        private async Task<TestHive> NewTestHiveAsync(params (string Name, SwarmRole Role, ushort Priority)[] members)
        {
            var s = await NewSwarmAsync();
            var keys = new List<SwarmKey>();
            foreach (var _ in members) keys.Add(await SwarmKey.GenerateAsync(Crypto));
            var reg = await RegistryAsync(s, 1, members.Select((m, i) => new SwarmMember(keys[i].PublicKey, m.Role, m.Priority, m.Name, 1)).ToArray());
            var nodes = new List<Node>();
            for (int i = 0; i < members.Length; i++)
            {
                var v = await PairedVerifierAsync(s, reg);
                nodes.Add(NewNode(members[i].Name, keys[i], v, null));
            }
            return new TestHive { Swarm = s, Registry = reg, Nodes = nodes };
        }

        private Node NewNode(string name, SwarmKey key, RegistryVerifier verifier, TimeProvider? time)
        {
            var node = new Node { Name = name, Key = key, Verifier = verifier, Coordinator = null! };
            node.Coordinator = NewCoordinator(node, time);
            return node;
        }

        private SwarmCoordinator NewCoordinator(Node node, TimeProvider? time)
        {
            var c = new SwarmCoordinator(Crypto, node.Key, node.Verifier, TestLease, time);
            c.OnChanged += ch => { lock (node.Changes) node.Changes.Add(ch); };
            c.OnRejected += (d, _) => { lock (node.Rejections) node.Rejections.Add(d); };
            return c;
        }

        /// <summary>Connects two members over real RTC, attaches both coordinators, and starts both sessions.</summary>
        private async Task LinkAsync(Node a, Node b)
        {
            var l = await SwarmLink.ConnectAsync(Crypto, a.Key, a.Verifier, b.Key, b.Verifier);
            a.Pcs.Add(l.PcA); b.Pcs.Add(l.PcB);
            var (sa, sb) = (l.A, l.B);
            a.Sessions.Add(sa); b.Sessions.Add(sb);
            a.Relayer?.Attach(sa); b.Relayer?.Attach(sb);
            a.Coordinator.Attach(sa); b.Coordinator.Attach(sb);
            sa.Start(); sb.Start();
        }

        private async Task MeshAsync(IEnumerable<Node> nodes)
        {
            var list = nodes.ToList();
            for (int i = 0; i < list.Count; i++)
                for (int j = i + 1; j < list.Count; j++)
                    await LinkAsync(list[i], list[j]);
        }

        /// <summary>Waits until every live node in <paramref name="nodes"/> sees <paramref name="leader"/> as coordinator at <paramref name="term"/> (any term when null).</summary>
        private static async Task AgreeAsync(IEnumerable<Node> nodes, Node leader, ulong? term, int ms, string what)
        {
            var list = nodes.Where(n => !n.Killed).ToList();
            var deadline = DateTime.UtcNow.AddMilliseconds(ms);
            while (true)
            {
                var ok = list.All(n => n.Coordinator.Coordinator is byte[] c && c.AsSpan().SequenceEqual(leader.Key.PublicKey) && (term == null || n.Coordinator.Term == term))
                    && leader.Coordinator.IsCoordinator
                    && list.Count(n => n.Coordinator.IsCoordinator) == 1;
                if (ok) return;
                if (DateTime.UtcNow > deadline)
                {
                    var view = string.Join("; ", list.Select(n =>
                    {
                        var c = n.Coordinator.Coordinator;
                        var who = c == null ? "none" : list.FirstOrDefault(x => x.Key.PublicKey.AsSpan().SequenceEqual(c))?.Name ?? "?";
                        return $"{n.Name}: coordinator {who}, term {n.Coordinator.Term}, rejected [{string.Join(",", n.Rejections)}]";
                    }));
                    throw new Exception($"{what}: no agreement on {leader.Name}{(term is ulong t ? $" at term {t}" : "")} within {ms} ms ({view})");
                }
                await Task.Delay(50);
            }
        }

        private static int Ms(TimeSpan t) => (int)t.TotalMilliseconds;

        /// <summary>
        /// Three eligible members and a worker with the HIGHEST priority: the top-ranked eligible member claims term 1 and
        /// every member agrees; the worker never coordinates; renewals keep the same term across several lease durations.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Lease_TopRankedEligibleClaims_AllAgree()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Coordinator, 30), ("B", SwarmRole.Coordinator, 20), ("C", SwarmRole.Admin, 10), ("W", SwarmRole.Worker, 99));
            await MeshAsync(h.Nodes);
            foreach (var n in h.Nodes) n.Coordinator.Start();
            await AgreeAsync(h.Nodes, h["A"], 1, Ms(TestLease) * 4, "first claim");
            // Hold through three lease durations: renewals, no new term, no other claimant.
            await Task.Delay(TestLease * 3);
            await AgreeAsync(h.Nodes, h["A"], 1, 100, "after three lease durations");
            Expect(!h["W"].Changes.Any(c => c.IsLocal), "the worker claimed the lease");
        }

        /// <summary>
        /// A member that starts before meeting anyone does not claim while the registry ranks an eligible member above it (Data's
        /// 3-machine M2, 2026-12-01: a member that had not yet met the coordinator claimed alone after one lease duration and planned the
        /// hive by itself). B starts with A, but they only link after B's first lease duration has passed. B waits its registry rank
        /// (k x ClaimStagger, long here), meets A, hears A's lease and never claims. Before, B ranked itself first among the zero members
        /// it could see and claimed at once.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Lease_StartedBeforeMeeting_WaitsForHigherRankedRegistryMember()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Coordinator, 20), ("B", SwarmRole.Coordinator, 10));
            foreach (var n in h.Nodes)
            {
                n.Coordinator.Dispose();
                n.Coordinator = new SwarmCoordinator(Crypto, n.Key, n.Verifier, TestLease) { ClaimStagger = TestLease * 4 };
                var node = n;
                n.Coordinator.OnChanged += ch => { lock (node.Changes) node.Changes.Add(ch); };
            }
            foreach (var n in h.Nodes) n.Coordinator.Start();
            await Task.Delay(TestLease * 1.25);   // past B's first lease duration, with no sessions at all
            Expect(!h["B"].Changes.Any(c => c.IsLocal), "B claimed before it had met anyone, though the registry ranks A above it");
            await LinkAsync(h["A"], h["B"]);
            await AgreeAsync(h.Nodes, h["A"], null, Ms(TestLease) * 4, "A coordinates once they meet");
            Expect(!h["B"].Changes.Any(c => c.IsLocal), "B claimed the lease while the registry ranked A above it");
        }

        /// <summary>
        /// The measured default (PLAN-Swarm item 3): the constructor without a duration uses 6 s, and a two-member hive on it elects
        /// the top-ranked member, then fails over to the other within about 1.5 x L of the coordinator's death (plus slack).
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Lease_DefaultDuration_SixSeconds_ElectsAndFailsOver()
        {
            Expect(SwarmCoordinator.DefaultLeaseDuration == TimeSpan.FromSeconds(6), $"DefaultLeaseDuration is {SwarmCoordinator.DefaultLeaseDuration}, not the measured 6 s");
            using var h = await NewTestHiveAsync(("A", SwarmRole.Coordinator, 20), ("B", SwarmRole.Coordinator, 10));
            foreach (var n in h.Nodes)
            {
                n.Coordinator.Dispose();
                var c = new SwarmCoordinator(Crypto, n.Key, n.Verifier);
                var node = n;
                c.OnChanged += ch => { lock (node.Changes) node.Changes.Add(ch); };
                c.OnRejected += (d, _) => { lock (node.Rejections) node.Rejections.Add(d); };
                n.Coordinator = c;
                Expect(c.LeaseDuration == SwarmCoordinator.DefaultLeaseDuration, $"the constructor without a duration gave {c.LeaseDuration}");
            }
            var l = SwarmCoordinator.DefaultLeaseDuration;
            await MeshAsync(h.Nodes);
            foreach (var n in h.Nodes) n.Coordinator.Start();
            await AgreeAsync(h.Nodes, h["A"], 1, Ms(l) * 3, "first claim on the default lease");
            var killed = System.Diagnostics.Stopwatch.StartNew();
            h["A"].Kill();
            await AgreeAsync(h.Nodes, h["B"], 2, Ms(l * 2.5), "failover on the default lease");
            Expect(killed.Elapsed <= l * 2.5, $"failover took {killed.ElapsedMilliseconds} ms");
        }

        /// <summary>
        /// The coordinator's process dies (no goodbye, links dropped): the next-ranked member takes over at Term + 1 and every
        /// survivor agrees (plan test 10).
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Lease_CoordinatorKilled_NextRankedTakesNextTerm()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Coordinator, 30), ("B", SwarmRole.Coordinator, 20), ("C", SwarmRole.Coordinator, 10));
            await MeshAsync(h.Nodes);
            foreach (var n in h.Nodes) n.Coordinator.Start();
            await AgreeAsync(h.Nodes, h["A"], 1, Ms(TestLease) * 4, "first claim");
            h["A"].Kill();
            // Expiry (one lease) plus at most one stagger (A may still look online to B) plus ticks.
            await AgreeAsync(h.Nodes, h["B"], 2, Ms(TestLease) * 4, "takeover");
        }

        /// <summary>
        /// Two members both claim the same term (each alone when it claimed), then meet: the higher-ranked one keeps the
        /// lease, the other steps down, and the term does not move (plan test 20: equal-term claims converge by rank).
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Lease_SameTermClaims_ConvergeOnHigherRank()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Coordinator, 30), ("B", SwarmRole.Coordinator, 20));
            foreach (var n in h.Nodes) n.Coordinator.Start();
            // Apart, each is the only eligible member it knows, so each claims term 1.
            await AgreeAsync(new[] { h["A"] }, h["A"], 1, Ms(TestLease) * 4, "A alone");
            await AgreeAsync(new[] { h["B"] }, h["B"], 1, Ms(TestLease) * 4, "B alone");
            await LinkAsync(h["A"], h["B"]);
            // Which side hears the other first is timing; either way the rule decides: A refuses B's equal-term lease as
            // Stale, or B adopts A's because A ranks higher. With the rank rule reversed they converge on B and this fails.
            await AgreeAsync(h.Nodes, h["A"], 1, Ms(TestLease) * 2, "after they meet");
            // And it stays that way.
            await Task.Delay(TestLease * 2);
            await AgreeAsync(h.Nodes, h["A"], 1, 100, "two lease durations later");
        }

        /// <summary>
        /// A partition heals with the lower-ranked side at a HIGHER term: the higher term wins on both sides, regardless of
        /// rank (plan: partition heal).
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Lease_PartitionHeal_HigherTermWins()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Coordinator, 30), ("B", SwarmRole.Coordinator, 20));
            foreach (var n in h.Nodes) n.Coordinator.Start();
            await AgreeAsync(new[] { h["A"] }, h["A"], 1, Ms(TestLease) * 4, "A alone");
            await AgreeAsync(new[] { h["B"] }, h["B"], 1, Ms(TestLease) * 4, "B alone");
            // B's side moves on: an owner override there names B at term 2.
            await h["B"].Coordinator.OverrideAsync(h.Swarm.Root, h["B"].Key.PublicKey);
            await AgreeAsync(new[] { h["B"] }, h["B"], 2, Ms(TestLease), "B at term 2");
            await LinkAsync(h["A"], h["B"]);
            // A ranks higher, so a rank-first rule would keep A; only the higher-term rule converges on B.
            await AgreeAsync(h.Nodes, h["B"], 2, Ms(TestLease) * 2, "after the partition heals");
        }

        /// <summary>
        /// A coordinator whose tick timer is starved (a background browser tab: measured 2026-11-30, throttled ticks pushed
        /// renewals to ~3 s apart, worst 5.2 s, with an L = 6 s lease) still renews in time, because it also runs the renew check
        /// on each heartbeat a peer sends. Here A ticks only every 1.5 L, far too rarely to renew a 2 s lease (a third is due every
        /// 0.67 s); B's 1 s heartbeats must keep it alive. Without that, B sees the lease lapse and claims term 2.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Lease_StarvedTick_RenewedByPeerHeartbeats()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Coordinator, 30), ("B", SwarmRole.Coordinator, 20));
            var a = h["A"];
            a.Coordinator.Dispose();
            a.Coordinator = new SwarmCoordinator(Crypto, a.Key, a.Verifier, TestLease) { TickInterval = TestLease * 1.5 };
            a.Coordinator.OnChanged += ch => { lock (a.Changes) a.Changes.Add(ch); };
            await MeshAsync(h.Nodes);
            foreach (var n in h.Nodes) n.Coordinator.Start();
            // A claims on its first tick after listening one lease duration: about 1.5 L in.
            await AgreeAsync(h.Nodes, a, 1, Ms(TestLease) * 6, "A's first claim");
            await Task.Delay(TestLease * 4); // two of A's ticks, each 1.5 lease durations apart
            await AgreeAsync(h.Nodes, a, 1, 100, "four lease durations later, A still holding term 1");
            lock (h["B"].Changes) Expect(h["B"].Changes.All(c => c.Term == 1), $"B saw a change of term: {string.Join(", ", h["B"].Changes.Select(c => c.Term))}");
        }

        /// <summary>
        /// An owner device overrides: a lease at the next term naming a lower-ranked member, signed by the root owner key.
        /// Every member follows it, the named member renews it under its own key, and the top-ranked member does not take
        /// it back.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Lease_OwnerOverride_NamesMember()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Coordinator, 30), ("B", SwarmRole.Coordinator, 20), ("O", SwarmRole.Owner, 10));
            await MeshAsync(h.Nodes);
            foreach (var n in h.Nodes) n.Coordinator.Start();
            await AgreeAsync(h.Nodes, h["A"], 1, Ms(TestLease) * 4, "first claim");
            await h["O"].Coordinator.OverrideAsync(h.Swarm.Root, h["B"].Key.PublicKey);
            await AgreeAsync(h.Nodes, h["B"], 2, Ms(TestLease), "the override");
            // Past several of the override's own durations: only B's renewals can be keeping it alive.
            await Task.Delay(TestLease * 3);
            await AgreeAsync(h.Nodes, h["B"], 2, 100, "three lease durations after the override");

            // An override needs an owner key; a member's own device key is refused before anything is signed.
            var refused = false;
            try { await h["A"].Coordinator.OverrideAsync(h["A"].Key, h["A"].Key.PublicKey); } catch (InvalidOperationException) { refused = true; }
            Expect(refused, "an override signed by a non-owner key was issued");
        }

        /// <summary>
        /// The coordinator's device runs with its wall clock an hour fast, another member's an hour slow. Leases are timed on
        /// each receiver's monotonic clock from receipt, so the lease holds through several durations without a new term,
        /// and a takeover still happens when it dies (plan test 21).
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Lease_SkewedClocks_HoldAndFailOver()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Coordinator, 30), ("B", SwarmRole.Coordinator, 20), ("C", SwarmRole.Coordinator, 10));
            h["A"].Coordinator.Dispose(); h["A"].Coordinator = NewCoordinator(h["A"], new SkewedTime(TimeSpan.FromHours(1)));
            h["B"].Coordinator.Dispose(); h["B"].Coordinator = NewCoordinator(h["B"], new SkewedTime(TimeSpan.FromHours(-1)));
            await MeshAsync(h.Nodes);
            foreach (var n in h.Nodes) n.Coordinator.Start();
            await AgreeAsync(h.Nodes, h["A"], 1, Ms(TestLease) * 4, "first claim");
            await Task.Delay(TestLease * 3);
            await AgreeAsync(h.Nodes, h["A"], 1, 100, "three lease durations later");
            h["A"].Kill();
            await AgreeAsync(h.Nodes, h["B"], 2, Ms(TestLease) * 4, "takeover");
        }

        /// <summary>
        /// A verified registry revokes the coordinator: its lease ends at once on every member that verifies it (no waiting
        /// for expiry), and the next-ranked member takes the next term.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Lease_CoordinatorRevoked_EndsAtOnce()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Coordinator, 30), ("B", SwarmRole.Coordinator, 20), ("C", SwarmRole.Coordinator, 10));
            await MeshAsync(h.Nodes);
            foreach (var n in h.Nodes) n.Coordinator.Start();
            await AgreeAsync(h.Nodes, h["A"], 1, Ms(TestLease) * 4, "first claim");
            var revoked = await RegistryAsync(h.Swarm, 2, h.Registry.Members.ToArray(), new[] { new SwarmRevocation(h["A"].Key.PublicKey, 2, "test") });
            var start = DateTime.UtcNow;
            foreach (var n in new[] { h["B"], h["C"] })
            {
                var d = await n.Verifier.AcceptAsync(revoked.ToWire());
                Expect(d == RegistryDecision.Accepted, $"{n.Name}: revocation registry {d}");
                n.Coordinator.OnRegistryChanged();
                foreach (var s in n.Sessions) s.OnRegistryChanged();
                Expect(n.Coordinator.Coordinator == null, $"{n.Name} still follows the revoked coordinator");
            }
            h["A"].Killed = true; // out of the agreement: it no longer verifies with the others
            await AgreeAsync(h.Nodes, h["B"], 2, Ms(TestLease), "takeover after the revocation");
            var took = DateTime.UtcNow - start;
            Expect(took < TestLease, $"takeover took {took.TotalMilliseconds:F0} ms; the revoked lease was waited out instead of ended");
        }

        /// <summary>
        /// Forged leases from an authenticated peer, sent raw on the service type: a lease naming another member and signed
        /// by a non-owner is refused (SignerNotOwner); a self-signed lease with a broken signature, and one for another hive,
        /// close the sender's session; a worker sending any lease is closed by the role gate. Nothing forged is adopted.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Lease_Forged_Refused()
        {
            using var h = await NewTestHiveAsync(("A", SwarmRole.Coordinator, 30), ("B", SwarmRole.Coordinator, 20), ("W", SwarmRole.Worker, 10));
            await LinkAsync(h["A"], h["B"]);
            await LinkAsync(h["A"], h["W"]);
            // A listens only (not started), so it adopts nothing of its own.
            var fromB = h["B"].Sessions.Single();
            var aFromB = h["A"].Sessions[0];
            var hive = h.Swarm.HiveId;
            var dur = (uint)Ms(TestLease);

            // B signs a lease naming A: an "override" by a non-owner.
            var notOwner = await SwarmLease.CreateSignedAsync(h["B"].Key, hive, 5, 0, h["A"].Key.PublicKey, dur);
            await fromB.SendServiceAsync(SwarmCoordinator.LeaseType, notOwner.ToWire(), SwarmChannelKind.Control);
            await WaitForAsync(() => h["A"].Rejections.Contains(LeaseDecision.SignerNotOwner), 5000, "SignerNotOwner");
            Expect(!aFromB.Closed.IsCompleted, "a refused (not hostile) lease closed the session");

            // B's own lease with one signature byte flipped.
            var good = await SwarmLease.CreateSignedAsync(h["B"].Key, hive, 6, 0, h["B"].Key.PublicKey, dur);
            var badSig = good with { Signature = good.Signature.Select((x, i) => i == 0 ? (byte)(x ^ 1) : x).ToArray() };
            await fromB.SendServiceAsync(SwarmCoordinator.LeaseType, badSig.ToWire(), SwarmChannelKind.Control);
            var reason = await Within(aFromB.Closed, 5000, "A to close B's session over a bad signature");
            Expect(reason == SwarmCloseReason.HandlerFailed && aFromB.CloseDetail?.Contains("BadSignature") == true, $"expected HandlerFailed (BadSignature), got {reason} ({aFromB.CloseDetail})");

            // A worker's lease never reaches the coordinator: the role gate closes the session first.
            var fromW = h["W"].Sessions.Single();
            var aFromW = h["A"].Sessions[1];
            var workerLease = await SwarmLease.CreateSignedAsync(h["W"].Key, hive, 7, 0, h["W"].Key.PublicKey, dur);
            await fromW.SendServiceAsync(SwarmCoordinator.LeaseType, workerLease.ToWire(), SwarmChannelKind.Control);
            reason = await Within(aFromW.Closed, 5000, "A to close the worker's session");
            Expect(reason == SwarmCloseReason.Unauthorized, $"expected Unauthorized, got {reason}");

            // Another hive's lease, on a fresh link.
            await LinkAsync(h["A"], h["B"]);
            var fromB2 = h["B"].Sessions.Last();
            var aFromB2 = h["A"].Sessions.Last();
            var otherHive = await SwarmLease.CreateSignedAsync(h["B"].Key, new byte[32], 8, 0, h["B"].Key.PublicKey, dur);
            await fromB2.SendServiceAsync(SwarmCoordinator.LeaseType, otherHive.ToWire(), SwarmChannelKind.Control);
            reason = await Within(aFromB2.Closed, 5000, "A to close over another hive's lease");
            Expect(reason == SwarmCloseReason.HandlerFailed && aFromB2.CloseDetail?.Contains("WrongHive") == true, $"expected HandlerFailed (WrongHive), got {reason} ({aFromB2.CloseDetail})");

            Expect(h["A"].Coordinator.Term == 0 && h["A"].Coordinator.Coordinator == null, $"A adopted a forged lease (term {h["A"].Coordinator.Term})");
        }

        private static async Task WaitForAsync(Func<bool> condition, int ms, string what)
        {
            var deadline = DateTime.UtcNow.AddMilliseconds(ms);
            while (!condition())
            {
                if (DateTime.UtcNow > deadline) throw new Exception($"timed out after {ms} ms waiting for {what}");
                await Task.Delay(25);
            }
        }
    }
}
