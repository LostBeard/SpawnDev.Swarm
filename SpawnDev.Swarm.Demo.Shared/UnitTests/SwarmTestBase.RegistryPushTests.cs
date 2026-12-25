using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>
    /// Registry push over open sessions (PLAN-Swarm 2d; Lore found the gap in SpawnGen, Data hardened the design): a change an owner
    /// makes reaches connected members within seconds, not at their next reconnect.
    /// </summary>
    public abstract partial class SwarmTestBase
    {
        private sealed record PushPair(SwarmConnector A, SwarmConnector B, RegistryVerifier VA, RegistryVerifier VB, List<SwarmSession> SA, List<SwarmSession> SB) : IAsyncDisposable
        {
            public async ValueTask DisposeAsync() { await A.DisposeAsync(); await B.DisposeAsync(); }
        }

        private async Task<PushPair> ConnectPairAsync(Swarm s, SwarmKey a, SwarmKey b, SwarmRegistry reg, ushort? bAnnounces = null, Action<SwarmSession>? register = null)
        {
            var p = MakePair(a, await PairedVerifierAsync(s, reg), b, await PairedVerifierAsync(s, reg), bAnnounces, register);
            await ConnectAsync(p);
            return p;
        }

        private static async Task ConnectAsync(PushPair p)
        {
            await p.A.StartAsync();
            await p.B.StartAsync();
            await WaitForAsync(() => { lock (p.SA) lock (p.SB) return p.SA.Count > 0 && p.SB.Count > 0; }, 45000, "both sessions");
        }

        // Two connectors, not started. The last two run once each, when that side has the peer's registry and has not sent its proof yet.
        private PushPair MakePair(SwarmKey a, RegistryVerifier va, SwarmKey b, RegistryVerifier vb, ushort? bAnnounces = null, Action<SwarmSession>? register = null,
            Func<Task>? aMeanwhile = null, Func<Task>? bMeanwhile = null, TimeSpan? timeout = null)
        {
            static Func<Task> Once(Func<Task>? run) => () => Interlocked.Exchange(ref run, null)?.Invoke() ?? Task.CompletedTask;
            var sa = new List<SwarmSession>();
            var sb = new List<SwarmSession>();
            Func<SwarmSession, Task> Track(List<SwarmSession> list) => ses => { register?.Invoke(ses); ses.Start(); lock (list) list.Add(ses); return Task.CompletedTask; };
            var ca = new SwarmConnector(Crypto, a, va, TrackerUrl) { ConfigureSocket = TrackerSocketOptions, OnSession = Track(sa), BeforeProof = Once(aMeanwhile), HandshakeTimeout = timeout ?? TimeSpan.FromSeconds(15) };
            var cb = new SwarmConnector(Crypto, b, vb, TrackerUrl) { ConfigureSocket = TrackerSocketOptions, OnSession = Track(sb), BeforeProof = Once(bMeanwhile), HandshakeAnnouncedVersion = bAnnounces, HandshakeTimeout = timeout ?? TimeSpan.FromSeconds(15) };
            return new PushPair(ca, cb, va, vb, sa, sb);
        }

        private static SwarmSession Only(List<SwarmSession> list) { lock (list) return list.Single(); }

        /// <summary>An owner's newer registry adopted at A reaches B over their OPEN session, without a reconnect.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Push_NewerRegistry_ReachesConnectedMember()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var c = await SwarmKey.GenerateAsync(Crypto);
            await using var p = await ConnectPairAsync(s, a, b, await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) }));
            var r2 = await RegistryAsync(s, 2, new[] { Member(a.PublicKey), Member(b.PublicKey), Member(c.PublicKey) });
            Expect(await p.VA.AcceptAsync(r2.ToWire()) == RegistryDecision.Accepted, "A refused r2");
            await WaitForAsync(() => p.VB.Current?.Seq == 2, 10000, "B to hold r2");
            Expect(!Only(p.SA).Closed.IsCompleted && !Only(p.SB).Closed.IsCompleted, "the push reconnected or closed the session");
        }

        /// <summary>
        /// A revocation adopted at A closes A's session with the revoked B (within the grace), and B, which got the push first, learns
        /// it was removed: RemovedFromHive, and its own sessions closed (Data).
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Push_Revocation_ClosesSessionAndTellsTheRemovedDevice()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            await using var p = await ConnectPairAsync(s, a, b, await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) }));
            var removed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            p.B.RemovedFromHive += () => removed.TrySetResult();
            var r2 = await RegistryAsync(s, 2, new[] { Member(a.PublicKey), Member(b.PublicKey) }, new[] { new SwarmRevocation(b.PublicKey, 2, "lost") });
            Expect(await p.VA.AcceptAsync(r2.ToWire()) == RegistryDecision.Accepted, "A refused r2");
            Expect(await Task.WhenAny(Only(p.SA).Closed, Task.Delay(5000)) == Only(p.SA).Closed, "A's session with the revoked B stayed open");
            Expect(await Task.WhenAny(removed.Task, Task.Delay(5000)) == removed.Task, "B was not told it was removed");
            Expect(Only(p.SB).Closed.IsCompleted, "the removed B kept its session");
        }

        /// <summary>
        /// An owner LEAVING its hive (Lore, 2026-12-01): A adopts a registry without its own device, which only an owner can sign. A
        /// pushes it to B before closing, so B learns A left (B holds the registry and closes its session with A); A is told it was
        /// removed and its sessions close. Before, A closed at once and B never heard.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Push_SelfRemoval_ReachesPeersBeforeClosing()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            await using var p = await ConnectPairAsync(s, a, b, await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) }));
            var removed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var aClosedWhenTold = false;
            // A leaving owner stops when told it left, as an app does. Without that, A's running connector would hand B the registry in
            // the handshake of a reconnect, and this test could not tell that from the push.
            p.A.RemovedFromHive += () => { aClosedWhenTold = Only(p.SA).Closed.IsCompleted; removed.TrySetResult(); _ = p.A.DisposeAsync().AsTask(); };
            var r2 = await RegistryAsync(s, 2, new[] { Member(b.PublicKey) }, new[] { new SwarmRevocation(a.PublicKey, 2, "left the hive") });
            Expect(await p.VA.AcceptAsync(r2.ToWire()) == RegistryDecision.Accepted, "A refused the registry that removes it");
            Expect(await Task.WhenAny(removed.Task, Task.Delay(5000)) == removed.Task, "A was not told it left");
            Expect(aClosedWhenTold, "A's session was still open when it was told it left");
            await WaitForAsync(() => p.VB.Current?.Seq == 2, 10000, "B to learn A left (only A's push before leaving can tell it: A has stopped)");
            Expect(await Task.WhenAny(Only(p.SB).Closed, Task.Delay(5000)) == Only(p.SB).Closed, "B kept its session with the departed A");
        }

        /// <summary>
        /// A registry that simply no longer lists B (no revocation entry) closes A's session with B: A re-checks its sessions on every
        /// adoption (Data: removed, not only revoked). B here is a version 3 member that never receives the push, so the close can
        /// only come from A's own re-check (a pushed-to B would close itself and hide it).
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Push_RemovedNotRevoked_ClosesSession()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            await using var p = await ConnectPairAsync(s, a, b, await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) }), bAnnounces: 3);
            var r2 = await RegistryAsync(s, 2, new[] { Member(a.PublicKey) });
            Expect(await p.VA.AcceptAsync(r2.ToWire()) == RegistryDecision.Accepted, "A refused r2");
            Expect(await Task.WhenAny(Only(p.SA).Closed, Task.Delay(5000)) == Only(p.SA).Closed, "A's session with the removed B stayed open");
            Expect(p.VB.Current!.Seq == 1, "B (version 3) was sent the registry, so this did not test A's own re-check");
        }

        /// <summary>A takeover applied at A reaches B over their open session: B's pin moves, then the new root's registry follows.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Push_Takeover_ReachesConnectedMember()
        {
            var s = await NewSwarmAsync();
            var co = await SwarmKey.GenerateAsync(Crypto);
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var members = new[] { Member(a.PublicKey), Member(b.PublicKey) };
            var r1 = await SwarmRegistry.CreateSignedAsync(s.Root, s.HiveId, 1, members, new[] { Owner(s.Root), Owner(co) }, NoRevocations);
            await using var p = await ConnectPairAsync(s, a, b, r1);
            Expect(await p.VA.AcceptRootRotationAsync((await RootRotation.CreateTakeoverAsync(co, s.HiveId, s.Root.PublicKey, 1, 1)).ToWire()) == RegistryDecision.Accepted, "A refused the takeover");
            await WaitForAsync(() => p.VB.PinnedRoot.AsSpan().SequenceEqual(co.PublicKey), 10000, "B to follow the takeover");
            var r2 = await SwarmRegistry.CreateSignedAsync(co, s.HiveId, 2, members, new[] { Owner(co) }, new[] { new SwarmRevocation(s.Root.PublicKey, 2, "lost") });
            Expect(await p.VA.AcceptAsync(r2.ToWire()) == RegistryDecision.Accepted, "A refused the new root's registry");
            await WaitForAsync(() => p.VB.Current?.Seq == 2, 10000, "B to hold the new root's registry");
        }

        /// <summary>
        /// A device that shuts down (its connector disposed, as HiveMember.DisposeAsync does) says goodbye: its peer's session closes
        /// RemoteClosed. Before, the connector disposed its connections without closing the sessions, and a session closed here
        /// had its connection closed at once, dropping the goodbye still queued, so the peer saw only its channels drop
        /// (ChannelClosed or ConnectionLost; Data's hive-m1-test, a browser client of a desktop host that closed).
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Connector_Dispose_PeerSeesRemoteClosed()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            await using var p = await ConnectPairAsync(s, a, b, await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) }));
            await p.A.DisposeAsync();
            var reason = await Within(Only(p.SB).Closed, 15000, "B's session to close after A shut down");
            Expect(reason == SwarmCloseReason.RemoteClosed, $"B saw {reason} ({Only(p.SB).CloseDetail}), expected RemoteClosed: A shut down without a goodbye that arrived");
        }

        /// <summary>
        /// The goodbye arrives although a lot of data is still on its way in front of it, when the session is closed and when the whole
        /// connector is disposed. The connection was closed at once, which discards everything the peer does not have yet, so the peer saw
        /// a lost connection (found by reading, 2026-12-24, after the same fault in pairing).
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Connector_Close_GoodbyeArrivesBehindData()
        {
            foreach (var dispose in new[] { false, true })
            {
                var what = dispose ? "connector disposed" : "session closed";
                var s = await NewSwarmAsync();
                var a = await SwarmKey.GenerateAsync(Crypto);
                var b = await SwarmKey.GenerateAsync(Crypto);
                await using var p = await ConnectPairAsync(s, a, b, await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) }),
                    register: ses => ses.Register(0x166, SwarmRole.Worker, _ => Task.CompletedTask));
                var (sa, sb) = (Only(p.SA), Only(p.SB));
                await sa.SendAsync(0x166, new byte[1_500_000]);
                Task? disposing = null;
                if (dispose) disposing = p.A.DisposeAsync().AsTask(); else sa.Close();
                Expect(sa.Closed.IsCompleted, $"{what}: Closed did not complete at once");
                var reason = await Within(sb.Closed, 15000, $"{what}: B's session to close");
                Expect(reason == SwarmCloseReason.RemoteClosed && sb.CloseDetail?.Contains("Local") == true, $"{what}: B saw {reason} ({sb.CloseDetail}), expected RemoteClosed with A's reason");
                if (disposing != null) await disposing;
                Expect(await Task.WhenAny(sa.Finished, Task.Delay(3000)) == sa.Finished, $"{what}: A kept the connection although B has closed it");
            }
        }

        /// <summary>Both sides close at the same moment: neither waits for the other to go first, and each keeps its own reason.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Connector_BothClose_NeitherWaits()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            await using var p = await ConnectPairAsync(s, a, b, await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) }));
            var (sa, sb) = (Only(p.SA), Only(p.SB));
            if (OperatingSystem.IsBrowser()) { sa.Close(); sb.Close(); } // one thread: nothing arrives in between
            else
            {
                // Hold both goodbyes back until both sides have closed, or the first one arrives before the second side closes.
                lock (sa.ControlWireLock) lock (sb.ControlWireLock)
                {
                    _ = Task.Run(sa.Close); _ = Task.Run(sb.Close);
                    Expect(SpinWait.SpinUntil(() => sa.Closed.IsCompleted && sb.Closed.IsCompleted, 5000), "the two sessions did not close");
                }
            }
            var both = Task.WhenAll(sa.Finished, sb.Finished);
            Expect(await Task.WhenAny(both, Task.Delay(3000)) == both, $"after 3 s A finished: {sa.Finished.IsCompleted}, B finished: {sb.Finished.IsCompleted}; each waited for the other");
            Expect(await sa.Closed == SwarmCloseReason.Local && await sb.Closed == SwarmCloseReason.Local && sa.CloseDetail == null && sb.CloseDetail == null,
                $"A: {await sa.Closed} ({sa.CloseDetail}), B: {await sb.Closed} ({sb.CloseDetail}); expected Local without a detail");
        }

        /// <summary>A peer that announced handshake 3 (a 0.3.0 member) is never sent a push: its session stays open (no UnknownType close).</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Push_NeverSentToAVersion3Peer()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            await using var p = await ConnectPairAsync(s, a, b, await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) }), bAnnounces: 3);
            Expect(Only(p.SA).PeerVersion == 3, $"A's session sees B as version {Only(p.SA).PeerVersion}, expected 3");
            var r2 = await RegistryAsync(s, 2, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            Expect(await p.VA.AcceptAsync(r2.ToWire()) == RegistryDecision.Accepted, "A refused r2");
            await Task.Delay(3000);
            Expect(!Only(p.SB).Closed.IsCompleted && !Only(p.SA).Closed.IsCompleted, $"the version 3 session closed ({(Only(p.SB).Closed.IsCompleted ? Only(p.SB).Closed.Result.ToString() : "open")})");
            Expect(p.VB.Current!.Seq == 1, "the version 3 peer was sent the registry");
        }

        /// <summary>
        /// A fork travels the whole line A - B - C (Data): a rival takeover reaches only A, which raises the conflict and forwards the
        /// rival once; B raises it and forwards; C, which only talks to B, raises it too.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Push_Fork_PropagatesAlongALine()
        {
            var s = await NewSwarmAsync();
            var co = await SwarmKey.GenerateAsync(Crypto);
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var c = await SwarmKey.GenerateAsync(Crypto);
            var r1 = await SwarmRegistry.CreateSignedAsync(s.Root, s.HiveId, 1, new[] { Member(a.PublicKey), Member(b.PublicKey), Member(c.PublicKey) },
                new[] { Owner(s.Root), Owner(co) }, NoRevocations);
            var va = await PairedVerifierAsync(s, r1); var vb = await PairedVerifierAsync(s, r1); var vc = await PairedVerifierAsync(s, r1);
            using var syncA = new SwarmRegistrySync(va, a.PublicKey);
            using var syncB = new SwarmRegistrySync(vb, b.PublicKey);
            using var syncC = new SwarmRegistrySync(vc, c.PublicKey);
            static SwarmSession Make(SwarmLinkEnd e) => new(e.PeerDevicePublicKey, e.Verifier, e.Control, e.Bulk) { PeerVersion = e.PeerVersion };
            using var ab = await SwarmLink.ConnectAsync(Crypto, a, va, b, vb, Make);
            using var bc = await SwarmLink.ConnectAsync(Crypto, b, vb, c, vc, Make);
            Expect(syncA.Attach(ab.A) && syncB.Attach(ab.B) && syncB.Attach(bc.A) && syncC.Attach(bc.B), "a link session was not attached");
            ab.A.Start(); ab.B.Start(); bc.A.Start(); bc.B.Start();
            var takeover = await RootRotation.CreateTakeoverAsync(co, s.HiveId, s.Root.PublicKey, 1, 1);
            foreach (var v in new[] { va, vb, vc }) Expect(await v.AcceptRootRotationAsync(takeover.ToWire()) is RegistryDecision.Accepted or RegistryDecision.NotNewer, "a member refused the takeover");
            var rival = await RootRotation.CreateSignedAsync(s.Root, s.HiveId, (await SwarmKey.GenerateAsync(Crypto)).PublicKey, 1);
            Expect(await va.AcceptRootRotationAsync(rival.ToWire()) == RegistryDecision.Conflict, "A did not raise the conflict");
            await WaitForAsync(() => vc.IsConflicted, 10000, "C (two hops away) to raise the conflict");
            Expect(vb.IsConflicted, "B did not raise the conflict");
        }

        private async Task<(SwarmLink Link, SwarmRegistrySync SyncA, Swarm S, SwarmKey A, SwarmKey B, SwarmRegistry R1)> BoundedPairAsync()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var r1 = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var va = await PairedVerifierAsync(s, r1); var vb = await PairedVerifierAsync(s, r1);
            var syncA = new SwarmRegistrySync(va, a.PublicKey);
            static SwarmSession Make(SwarmLinkEnd e) => new(e.PeerDevicePublicKey, e.Verifier, e.Control, e.Bulk) { PeerVersion = e.PeerVersion };
            var ab = await SwarmLink.ConnectAsync(Crypto, a, va, b, vb, Make);
            Expect(syncA.Attach(ab.A), "A's session was not attached");
            ab.A.Start(); ab.B.Start();
            return (ab, syncA, s, a, b, r1);
        }

        private static byte[] PushOf(SwarmRegistry? registry, int links = 0) =>
            new CanonicalWriter().U8(3).List(Enumerable.Range(0, links).Select(_ => new byte[] { 1 }).ToArray(), (w, x) => w.Bytes(x).Bytes(Array.Empty<byte>()))
                .Bytes(registry?.ToWire() ?? Array.Empty<byte>()).ToArray();

        /// <summary>
        /// The receiver is bounded (Data): a push with more than 64 rotation links is dropped; pushes that end in no adoption (here:
        /// stale) are budgeted per peer (30 a minute by default) and the rest dropped before any verification.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Push_Receiver_CapsLinksAndBudgetsStalePushes()
        {
            var (ab, syncA, _, _, _, r1) = await BoundedPairAsync();
            using (ab) using (syncA)
            {
                await ab.B.SendServiceAsync(SwarmServiceTypes.RegistrySync, PushOf(null, SwarmRegistrySync.MaxLinks + 1), SwarmChannelKind.Control);
                await WaitForAsync(() => syncA.DroppedPushes == 1, 5000, "the over-long push to be dropped (on a fresh budget)");
                for (int i = 0; i < 100; i++) await ab.B.SendServiceAsync(SwarmServiceTypes.RegistrySync, PushOf(r1), SwarmChannelKind.Control);
                await WaitForAsync(() => syncA.DroppedPushes >= 70, 10000, "the stale pushes beyond the budget to be dropped");
                Expect(!ab.A.Closed.IsCompleted, $"the session closed ({(ab.A.Closed.IsCompleted ? ab.A.Closed.Result.ToString() : "open")})");
            }
        }

        /// <summary>
        /// Pushes that CLAIM something newer but do not adopt count too (Data): newer-seq registries signed by a stranger (valid
        /// signature, unauthorised signer) pass the cheap check, fail verification, are charged, and after the budget are dropped
        /// unverified. A newer-seq registry whose signature does not verify closes the session at once: that peer is misbehaving.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Push_Receiver_BudgetsUnauthorisedAndClosesOnBadSignature()
        {
            var (ab, syncA, s, a, b, r1) = await BoundedPairAsync();
            using (ab) using (syncA)
            {
                var stranger = await SwarmKey.GenerateAsync(Crypto);
                var forged = await SwarmRegistry.CreateSignedAsync(stranger, s.HiveId, 2, new[] { Member(a.PublicKey), Member(b.PublicKey) }, new[] { Owner(stranger) }, NoRevocations);
                for (int i = 0; i < 100; i++) await ab.B.SendServiceAsync(SwarmServiceTypes.RegistrySync, PushOf(forged), SwarmChannelKind.Control);
                await WaitForAsync(() => syncA.DroppedPushes >= 70, 10000, "unauthorised newer-seq pushes beyond the budget to be dropped unverified");
                Expect(!ab.A.Closed.IsCompleted, "an unauthorised (validly signed) push closed the session");
            }
            var (ab2, syncA2, s2, a2, b2, r1b) = await BoundedPairAsync();
            using (ab2) using (syncA2)
            {
                var r2 = await RegistryAsync(s2, 2, new[] { Member(a2.PublicKey), Member(b2.PublicKey) });
                var badSig = r2 with { Signature = (byte[])r1b.Signature.Clone() };
                await ab2.B.SendServiceAsync(SwarmServiceTypes.RegistrySync, PushOf(badSig), SwarmChannelKind.Control);
                Expect(await Task.WhenAny(ab2.A.Closed, Task.Delay(5000)) == ab2.A.Closed, "a push with a bad signature did not close the session");
            }
        }
    }
}
