using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>
    /// What a device adopts between the exchange of registries in a handshake and the start of the session (Worf, 2026-12-25: an owner
    /// that signed its dropped change again at once; the owner it was just meeting never got it, and nothing said so).
    /// </summary>
    public abstract partial class SwarmTestBase
    {
        private static void ExpectOpen(PushPair p, string who) =>
            Expect(!Only(p.SA).Closed.IsCompleted && !Only(p.SB).Closed.IsCompleted, $"{who}: a session closed");

        // What B holds when its first session closes. Later it would learn the same by connecting again, which is not what is tested here.
        private static Task<ulong> HeldWhenBsSessionCloses(PushPair p)
        {
            var held = new TaskCompletionSource<ulong>(TaskCreationOptions.RunContinuationsAsynchronously);
            var register = p.B.OnSession!;
            p.B.OnSession = session =>
            {
                _ = session.Closed.ContinueWith(_ => held.TrySetResult(p.VB.Current!.Seq), TaskContinuationOptions.ExecuteSynchronously);
                return register(session);
            };
            return held.Task;
        }

        /// <summary>A newer registry, to a peer of this version and to one that announced 4.</summary>
        [TestMethod(Timeout = 120_000)]
        public async Task HandshakeWindow_Registry_ReachesThePeer()
        {
            foreach (var version in new ushort?[] { null, 4 })
            {
                var who = $"peer version {version?.ToString() ?? "current"}";
                var s = await NewSwarmAsync();
                var (a, b, c) = (await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto));
                var r1 = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
                var r2 = await RegistryAsync(s, 2, new[] { Member(a.PublicKey), Member(b.PublicKey), Member(c.PublicKey) });
                var (va, vb) = (await PairedVerifierAsync(s, r1), await PairedVerifierAsync(s, r1));
                await using var p = MakePair(a, va, b, vb, version, aMeanwhile: () => ExpectDecision(va, r2.ToWire(), RegistryDecision.Accepted, $"{who}: A, r2"));
                await ConnectAsync(p);
                Expect(va.Current!.Seq == 2, $"{who}: test setup: A did not adopt r2 during the handshake");
                await WaitForAsync(() => vb.Current?.Seq == 2, 10000, $"{who}: B to hold r2");
                ExpectOpen(p, who);
            }
        }

        /// <summary>A takeover without a new registry.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task HandshakeWindow_Takeover_ReachesThePeer()
        {
            var s = await NewSwarmAsync();
            var (co, a, b) = (await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto));
            var r1 = await SignAsync(s, s.Root, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) }, new[] { Owner(s.Root), Owner(co) });
            var takeover = await RootRotation.CreateTakeoverAsync(co, s.HiveId, s.Root.PublicKey, 1, 1);
            var (va, vb) = (await PairedVerifierAsync(s, r1), await PairedVerifierAsync(s, r1));
            await using var p = MakePair(a, va, b, vb, aMeanwhile: async () => Expect(await va.AcceptRootRotationAsync(takeover.ToWire()) == RegistryDecision.Accepted, "A refused the takeover"));
            await ConnectAsync(p);
            Expect(va.PinnedRoot.AsSpan().SequenceEqual(co.PublicKey), "test setup: A did not follow the takeover during the handshake");
            await WaitForAsync(() => vb.PinnedRoot.AsSpan().SequenceEqual(co.PublicKey), 10000, "B to follow the takeover");
            ExpectOpen(p, "takeover");
        }

        /// <summary>A second takeover out of the same root: the peer has to learn that the hive is in conflict.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task HandshakeWindow_Conflict_ReachesThePeer()
        {
            var s = await NewSwarmAsync();
            var (co, a, b) = (await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto));
            var r1 = await SignAsync(s, s.Root, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) }, new[] { Owner(s.Root), Owner(co) });
            var takeover = await RootRotation.CreateTakeoverAsync(co, s.HiveId, s.Root.PublicKey, 1, 1);
            var rival = await RootRotation.CreateSignedAsync(s.Root, s.HiveId, (await SwarmKey.GenerateAsync(Crypto)).PublicKey, 1);
            var (va, vb) = (await PairedVerifierAsync(s, r1), await PairedVerifierAsync(s, r1));
            foreach (var v in new[] { va, vb }) Expect(await v.AcceptRootRotationAsync(takeover.ToWire()) == RegistryDecision.Accepted, "test setup: the takeover was refused");
            await using var p = MakePair(a, va, b, vb, aMeanwhile: async () => Expect(await va.AcceptRootRotationAsync(rival.ToWire()) == RegistryDecision.Conflict, "A did not raise the conflict"));
            await ConnectAsync(p);
            Expect(va.IsConflicted, "test setup: A met no conflict during the handshake");
            await WaitForAsync(() => vb.IsConflicted, 10000, "B to raise the conflict");
        }

        /// <summary>Nothing but what the registry follows, which the peer needs to notice a dropped change.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task HandshakeWindow_History_ReachesThePeer()
        {
            var s = await NewSwarmAsync();
            var (a, b) = (await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto));
            var members = new[] { Member(a.PublicKey), Member(b.PublicKey) };
            var (r1, r2, r3) = (await RegistryAsync(s, 1, members), await RegistryAsync(s, 2, members), await RegistryAsync(s, 3, members));
            var knowsAll = await WitnessAsync(s, r1, r2, r3);
            var (va, vb) = (await PairedVerifierAsync(s, r3), await PairedVerifierAsync(s, r3));
            await using var p = MakePair(a, va, b, vb, aMeanwhile: () => va.LearnHistoryAsync(knowsAll.History));
            await ConnectAsync(p);
            Expect(va.History.Count == 3, $"test setup: A knows {va.History.Count} registries after the handshake, expected 3");
            await WaitForAsync(() => vb.History.Count == 3, 10000, "B to know what r3 follows");
            ExpectOpen(p, "history");
        }

        /// <summary>
        /// Worf's case: two owners changed the hive while apart and meet. The one whose change was dropped signs it again at once, on top of
        /// the other's, while the handshake is still running. Both must end with both changes.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task HandshakeWindow_OwnerSignsItsDroppedChangeAgain()
        {
            var h = await NewCoOwnerHiveAsync();
            var all = new[] { Owner(h.S.Root), Owner(h.B), Owner(h.C) };
            var (phone, tablet) = (Member((await SwarmKey.GenerateAsync(Crypto)).PublicKey), Member((await SwarmKey.GenerateAsync(Crypto)).PublicKey));
            var (vb, vc) = (await WitnessAsync(h.S, h.R1, h.R2, h.R3, await SignAsync(h.S, h.B, 4, h.Members.Append(phone).ToArray(), all)),
                await WitnessAsync(h.S, h.R1, h.R2, h.R3, await SignAsync(h.S, h.C, 4, h.Members.Append(tablet).ToArray(), all)));
            var both = h.Members.Append(phone).Append(tablet).ToArray();
            Task? again = null;
            // Both are told of the fork; WasCurrent says whose change was dropped. Not awaited in the handler: AcceptAsync raises it and is not done yet.
            void SignAgain(RegistryVerifier v, SwarmKey owner) => v.RegistryForked += fork => { if (fork.WasCurrent) again = Task.Run(async () =>
                await ExpectDecision(v, (await SignAsync(h.S, owner, 5, both, all)).ToWire(), RegistryDecision.Accepted, "the change signed again")); };
            SignAgain(vb, h.B); SignAgain(vc, h.C);
            await using var p = MakePair(h.B, vb, h.C, vc, aMeanwhile: () => again ?? Task.CompletedTask, bMeanwhile: () => again ?? Task.CompletedTask);
            await ConnectAsync(p);
            Expect(again != null, "test setup: no owner was told that its change was dropped");
            await again!;
            await WaitForAsync(() => vb.Current!.Seq == 5 && Same(vb.Current, vc.Current), 10000, "both owners to hold the registry with both changes");
            ExpectOpen(p, "signed again");
        }

        /// <summary>
        /// The device this one is shaking hands with is removed meanwhile: the app is never given a session with it, hears why, and the removed
        /// device is told. Revoked, and only no longer listed; the last one is a member that takes no pushes and so cannot close by itself.
        /// </summary>
        [TestMethod(Timeout = 150_000)]
        public async Task HandshakeWindow_RemovedPeer_GetsNoSession()
        {
            foreach (var (revoke, version) in new (bool, ushort?)[] { (true, null), (false, null), (true, 3) })
            {
                var who = $"{(revoke ? "revoked" : "no longer listed")}, peer version {version?.ToString() ?? "current"}";
                var s = await NewSwarmAsync();
                var (a, b) = (await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto));
                var r1 = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
                var r2 = await RegistryAsync(s, 2, new[] { Member(a.PublicKey) }, revoke ? new[] { new SwarmRevocation(b.PublicKey, 2, "lost") } : null);
                var (va, vb) = (await PairedVerifierAsync(s, r1), await PairedVerifierAsync(s, r1));
                await using var p = MakePair(a, va, b, vb, version, aMeanwhile: () => ExpectDecision(va, r2.ToWire(), RegistryDecision.Accepted, $"{who}: A, r2"));
                var failed = new TaskCompletionSource<SwarmHandshakeResult>(TaskCreationOptions.RunContinuationsAsynchronously);
                var removed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                p.A.OnHandshakeFailed += r => failed.TrySetResult(r);
                p.B.RemovedFromHive += () => removed.TrySetResult(true);
                var held = HeldWhenBsSessionCloses(p);
                await p.A.StartAsync();
                await p.B.StartAsync();
                var result = await Within(failed.Task, 45000, $"{who}: A to hear that the peer was refused");
                Expect(va.Current!.Seq == 2, $"{who}: test setup: A did not adopt r2 during the handshake");
                Expect(result.Failure == (revoke ? HandshakeFailure.PeerRevoked : HandshakeFailure.PeerNotEnrolled), $"{who}: A was told {result.Failure} ({result.Detail})");
                Expect(result.PeerDevicePublicKey?.AsSpan().SequenceEqual(b.PublicKey) == true, $"{who}: A was not told which device");
                lock (p.SA) Expect(p.SA.Count == 0, $"{who}: A's app was given a session with the removed device");
                var seq = await Within(held, 10000, $"{who}: B's session to close");
                Expect(seq == (version == null ? 2UL : 1UL), $"{who}: B held registry {seq} when its session closed");
                if (version == null) await Within(removed.Task, 10000, $"{who}: B to hear that it was removed");
            }
        }

        /// <summary>This device leaves the hive meanwhile: no session for its app, and the peer still learns that it left.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task HandshakeWindow_ThisDeviceLeaves_PeerLearnsIt()
        {
            var s = await NewSwarmAsync();
            var (a, b) = (await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto));
            var r1 = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var r2 = await RegistryAsync(s, 2, new[] { Member(b.PublicKey) }, new[] { new SwarmRevocation(a.PublicKey, 2, "left the hive") });
            var (va, vb) = (await PairedVerifierAsync(s, r1), await PairedVerifierAsync(s, r1));
            await using var p = MakePair(a, va, b, vb, aMeanwhile: () => ExpectDecision(va, r2.ToWire(), RegistryDecision.Accepted, "A, r2"));
            var left = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            p.A.RemovedFromHive += () => left.TrySetResult(true);
            var held = HeldWhenBsSessionCloses(p);
            await p.A.StartAsync();
            await p.B.StartAsync();
            await Within(left.Task, 45000, "A to hear that it left");
            var seq = await Within(held, 10000, "B's session with A to close");
            Expect(seq == 2, $"B held registry {seq} when its session with A closed: it did not learn that A left");
            lock (p.SA) Expect(p.SA.Count == 0, "A's app was given a session after A had left the hive");
        }

        /// <summary>After an ordinary handshake there is nothing to send, whoever was ahead: otherwise every connection would begin with a push.</summary>
        [TestMethod(Timeout = 120_000)]
        public async Task HandshakeWindow_NothingNew_NothingToSend()
        {
            var h = await NewCoOwnerHiveAsync();
            var all = new[] { Owner(h.S.Root), Owner(h.B), Owner(h.C) };
            var (b4, c4) = (await SignAsync(h.S, h.B, 4, h.Members.Take(3).ToArray(), all), await SignAsync(h.S, h.C, 4, h.Members, all));
            async Task Meet(string who, RegistryVerifier vb, RegistryVerifier vc, ushort version = SwarmHello.CurrentVersion)
            {
                using var link = await ConnectAsync();
                var rb = new SwarmHandshake(Crypto, h.B, vb).RunAsync(link.A);
                var rc = new SwarmHandshake(Crypto, h.C, vc) { AnnouncedVersion = version }.RunAsync(link.B);
                var (resB, resC) = (await rb, await rc);
                Expect(resB.Succeeded && resC.Succeeded, $"{who}: {resB.Failure} ({resB.Detail}), {resC.Failure} ({resC.Detail})");
                Expect(Same(vb.Current, vc.Current), $"{who}: the two hold different registries");
                foreach (var (side, channel, verifier, peerVersion) in new[] { ("B", link.A, vb, resB.PeerVersion), ("C", link.B, vc, SwarmHello.CurrentVersion) })
                {
                    var knows = channel.PeerKnows;
                    Expect(knows != null, $"{who}: {side} did not record what the peer knows");
                    Expect(!knows!.Lacks(verifier, peerVersion), $"{who}: {side} would send the peer what it has");
                    Expect(knows.NewConflict(verifier) == null, $"{who}: {side} would send the peer a conflict");
                }
            }
            await Meet("the same registry", await WitnessAsync(h.S, h.R1, h.R2, h.R3), await WitnessAsync(h.S, h.R1, h.R2, h.R3));
            await Meet("B ahead, with a proof", await WitnessAsync(h.S, h.R1, h.R2, h.R3, h.R4), await WitnessAsync(h.S, h.R1));
            await Meet("C ahead, with a proof", await WitnessAsync(h.S, h.R1), await WitnessAsync(h.S, h.R1, h.R2, h.R3, h.R4));
            await Meet("two with one number", await WitnessAsync(h.S, h.R1, h.R2, h.R3, b4), await WitnessAsync(h.S, h.R1, h.R2, h.R3, c4));
            await Meet("only C knows what it follows", await PairedVerifierAsync(h.S, h.R2), await WitnessAsync(h.S, h.R1, h.R2));
            await Meet("version 4, the same", await WitnessAsync(h.S, h.R1, h.R2), await WitnessAsync(h.S, h.R1, h.R2), 4);
            await Meet("version 4, B ahead", await WitnessAsync(h.S, h.R1, h.R2), await WitnessAsync(h.S, h.R1), 4);
            await Meet("version 4, C ahead", await WitnessAsync(h.S, h.R1), await WitnessAsync(h.S, h.R1, h.R2), 4);
            var (moved, behind) = (await WitnessAsync(h.S, h.R1, h.R2, h.R3), await WitnessAsync(h.S, h.R1, h.R2, h.R3));
            var takeover = await RootRotation.CreateTakeoverAsync(h.B, h.S.HiveId, h.S.Root.PublicKey, 1, 3);
            Expect(await moved.AcceptRootRotationAsync(takeover.ToWire()) == RegistryDecision.Accepted, "test setup: the takeover was refused");
            await Meet("B followed a takeover", moved, behind);
        }
    }
}
