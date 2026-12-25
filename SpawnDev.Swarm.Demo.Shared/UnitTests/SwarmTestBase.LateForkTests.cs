using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>
    /// Two owners change the hive while apart, and the first device one of them meets again was let in meanwhile (Worf, 2026-12-25, five devices
    /// in BrainSpawn): that device knows only the registry it was let in with, so nobody was told that a change was dropped, and a removed
    /// tablet was a member again without a word.
    /// </summary>
    public abstract partial class SwarmTestBase
    {
        /// <summary>
        /// The PC (the root) and the laptop (C) share 1 to 4 and part. <paramref name="Pc5"/>: the PC removes the tablet. <paramref name="Laptop5"/>: the
        /// laptop removes the phone; <paramref name="Laptop6"/>: it lets the watch in, and the tablet is still a member.
        /// </summary>
        private sealed record PartedHive(CoOwnerHive H, SwarmKey Watch, SwarmRegistry[] Common, SwarmRegistry Pc5, SwarmRegistry Laptop5, SwarmRegistry Laptop6,
            SwarmMember[] AfterLaptop, SwarmOwner[] Owners, SwarmRevocation[] LaptopRevoked)
        {
            public Swarm S => H.S;
            public SwarmKey Pc => H.S.Root;
            public SwarmKey Laptop => H.C;
        }

        private async Task<PartedHive> NewPartedHiveAsync()
        {
            var h = await NewCoOwnerHiveAsync();
            var owners = new[] { Owner(h.S.Root), Owner(h.B), Owner(h.C) };
            var watch = await SwarmKey.GenerateAsync(Crypto);
            var phone = Member((await SwarmKey.GenerateAsync(Crypto)).PublicKey);
            var tablet = Member((await SwarmKey.GenerateAsync(Crypto)).PublicKey);
            var tabletGone = new[] { new SwarmRevocation(tablet.DevicePublicKey, 1, "removed") };
            var phoneGone = new[] { new SwarmRevocation(phone.DevicePublicKey, 1, "removed") };
            var withWatch = h.Members.Append(tablet).Append(Member(watch.PublicKey)).ToArray();
            var r4 = await SignAsync(h.S, h.S.Root, 4, h.Members.Append(phone).Append(tablet).ToArray(), owners);
            return new PartedHive(h, watch, new[] { h.R1, h.R2, h.R3, r4 },
                await SignAsync(h.S, h.S.Root, 5, h.Members.Append(phone).ToArray(), owners, tabletGone),
                await SignAsync(h.S, h.C, 5, h.Members.Append(tablet).ToArray(), owners, phoneGone),
                await SignAsync(h.S, h.C, 6, withWatch, owners, phoneGone), withWatch, owners, phoneGone);
        }

        private Task<RegistryVerifier> LaptopAsync(PartedHive p) => WitnessAsync(p.S, p.Common.Append(p.Laptop5).Append(p.Laptop6).ToArray());

        // What the watch holds right after its pairing: the registry that lists it and what proves that one, and nothing of what came before.
        private async Task<RegistryVerifier> PairedWatchAsync(PartedHive p, RegistryVerifier laptop)
        {
            var watch = new RegistryVerifier(Crypto, p.S.HiveId, p.S.Root.PublicKey);
            var decision = await watch.AcceptAsync(p.Laptop6.ToWire(), Proof(laptop));
            Expect(decision == RegistryDecision.Accepted && watch.History.Count == 1, $"test setup: the watch answered {decision} and knows {watch.History.Count} registries, expected only the one it was let in with");
            return watch;
        }

        private async Task HandshakeAsync(SwarmKey a, RegistryVerifier va, SwarmKey b, RegistryVerifier vb, string who)
        {
            using var link = await ConnectAsync();
            var ra = new SwarmHandshake(Crypto, a, va).RunAsync(link.A);
            var rb = new SwarmHandshake(Crypto, b, vb).RunAsync(link.B);
            var (resA, resB) = (await ra, await rb);
            Expect(resA.Succeeded && resB.Succeeded, $"{who}: {resA.Failure} ({resA.Detail}), {resB.Failure} ({resB.Detail})");
            Expect(Same(va.Current, vb.Current), $"{who}: the two hold different registries after the handshake");
        }

        private static void ExpectTold(List<RegistryFork> told, SwarmRegistry dropped, SwarmRegistry kept, ulong? common, string who)
        {
            Expect(told.Count == 1, $"{who}: told {told.Count} times that a change was dropped, expected once");
            Expect(Same(told[0].Dropped, dropped) && Same(told[0].Kept, kept) && told[0].WasCurrent, $"{who}: told that {told[0].Dropped.Seq} was dropped for {told[0].Kept.Seq} (was current: {told[0].WasCurrent}), expected {dropped.Seq} for {kept.Seq}");
            Expect(told[0].LastCommonSeq == common, $"{who}: the last common one is {told[0].LastCommonSeq?.ToString() ?? "unknown"}, expected {common?.ToString() ?? "unknown"}");
        }

        /// <summary>
        /// The PC meets the watch first and the laptop after that, with and without a restart in between: it is told once, by the laptop, although the
        /// two hold the same registry by then. Until then it does not hand its own dropped registry on as one that the current one follows.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task LateFork_NewcomerMetFirst_ToldByTheNextOne()
        {
            var p = await NewPartedHiveAsync();
            foreach (var restart in new[] { false, true })
            {
                var who = restart ? "the PC, restarted in between" : "the PC";
                var laptop = await LaptopAsync(p);
                var watch = await PairedWatchAsync(p, laptop);
                var pc = await WitnessAsync(p.S, p.Common.Append(p.Pc5).ToArray());
                var told = Forks(pc);
                await HandshakeAsync(p.Pc, pc, p.Watch, watch, $"{who} and the watch");
                Expect(Same(pc.Current, p.Laptop6) && told.Count == 0, $"{who}: holds {pc.Current!.Seq} after the watch, and was told {told.Count} times what the watch cannot know");
                Expect(!pc.History.Any(RegistryRef.Of(p.Pc5).Is), $"{who}: says that the current registry follows its own dropped one");
                Expect(!watch.History.Any(RegistryRef.Of(p.Pc5).Is), $"{who}: the watch took the dropped registry for one that its own follows");
                if (restart)
                {
                    var kept = pc.ExportTrustState();
                    Expect(kept[0] == RegistryVerifier.TrustStateFormatUnsettled, $"{who}: the trust state has format {kept[0]}");
                    pc = await RegistryVerifier.RestoreAsync(Crypto, p.S.HiveId, kept, p.S.Root.PublicKey);
                    told = Forks(pc);
                }
                var saves = 0;
                pc.TrustStateChanged += () => saves++;
                await HandshakeAsync(p.Pc, pc, p.Laptop, laptop, $"{who} and the laptop");
                ExpectTold(told, p.Pc5, p.Laptop6, 4, who);
                Expect(saves > 0, $"{who}: the app was not asked to save that this is settled");
                // Said once: not again to the same device, nor after a restart.
                await HandshakeAsync(p.Pc, pc, p.Laptop, laptop, $"{who} and the laptop again");
                Expect(told.Count == 1, $"{who}: told {told.Count} times in all");
                var after = pc.ExportTrustState();
                Expect(after[0] == RegistryVerifier.TrustStateFormatWithProof, $"{who}: the trust state has format {after[0]} with nothing unsettled");
                pc = await RegistryVerifier.RestoreAsync(Crypto, p.S.HiveId, after, p.S.Root.PublicKey);
                told = Forks(pc);
                await HandshakeAsync(p.Pc, pc, p.Laptop, laptop, $"{who} and the laptop after one more restart");
                Expect(told.Count == 0, $"{who}: told again after a restart");
            }
        }

        /// <summary>
        /// The watch learns from the laptop what lies before the registry they both hold. A PC that meets it after that is told at once; one that has an open
        /// session with it is told as soon as the watch knows.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task LateFork_NewcomerLearnsAndPassesItOn()
        {
            var p = await NewPartedHiveAsync();
            var laptop = await LaptopAsync(p);
            var watch = await PairedWatchAsync(p, laptop);
            var toldWatch = Forks(watch);
            await HandshakeAsync(p.Watch, watch, p.Laptop, laptop, "the watch and the laptop");
            Expect(watch.History.Count == 6 && toldWatch.Count == 0, $"the watch knows {watch.History.Count} registries, expected 6, and was told {toldWatch.Count} times of a dropped change");
            var pc = await WitnessAsync(p.S, p.Common.Append(p.Pc5).ToArray());
            var told = Forks(pc);
            await HandshakeAsync(p.Pc, pc, p.Watch, watch, "the PC and the watch");
            ExpectTold(told, p.Pc5, p.Laptop6, 4, "the PC, from the watch that had met the laptop");

            watch = await PairedWatchAsync(p, laptop);
            pc = await WitnessAsync(p.S, p.Common.Append(p.Pc5).ToArray());
            told = Forks(pc);
            static SwarmSession Make(SwarmLinkEnd e) => new(e.PeerDevicePublicKey, e.Verifier, e.Control, e.Bulk) { PeerVersion = e.PeerVersion };
            using var link = await SwarmLink.ConnectAsync(Crypto, p.Pc, pc, p.Watch, watch, Make);
            using var syncPc = new SwarmRegistrySync(pc, p.Pc.PublicKey);
            using var syncWatch = new SwarmRegistrySync(watch, p.Watch.PublicKey);
            Expect(syncPc.Attach(link.A) && syncWatch.Attach(link.B), "a session was not attached");
            link.A.Start(); link.B.Start();
            Expect(Same(pc.Current, p.Laptop6) && told.Count == 0, $"connected: the PC holds {pc.Current!.Seq} and was told {told.Count} times");
            await HandshakeAsync(p.Watch, watch, p.Laptop, laptop, "the watch and the laptop, with the PC connected to the watch");
            await WaitForAsync(() => told.Count > 0, 10000, "the PC to be told over its session with the watch");
            ExpectTold(told, p.Pc5, p.Laptop6, 4, "the PC, over its session with the watch");
            Expect(!link.A.Closed.IsCompleted && !link.B.Closed.IsCompleted, "a session closed");
        }

        /// <summary>
        /// Nobody signs a history. A device that says the new registry follows the PC's, although the tablet is a member again, does not end the matter: the
        /// laptop's word against it still counts. And a history that comes with a registry this device refuses says nothing.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task LateFork_OneDevicesWordIsNotEnough()
        {
            var p = await NewPartedHiveAsync();
            var laptop = await LaptopAsync(p);
            var claimed = p.Common.Append(p.Pc5).Append(p.Laptop6).Select(RegistryRef.Of).ToList();
            var tablet = new RegistryVerifier(Crypto, p.S.HiveId, p.S.Root.PublicKey);
            Expect(await tablet.AcceptAsync(p.Laptop6.ToWire(), Proof(laptop), claimed) == RegistryDecision.Accepted, "test setup: the tablet");
            var pc = await WitnessAsync(p.S, p.Common.Append(p.Pc5).ToArray());
            var told = Forks(pc);
            await HandshakeAsync(p.Pc, pc, p.Watch, tablet, "the PC and a device that says nothing was dropped");
            Expect(told.Count == 0, "told by a device that says nothing was dropped");

            // Signed by the laptop, then changed: the signature does not verify.
            var l7 = await SignAsync(p.S, p.Laptop, 7, p.AfterLaptop, p.Owners, p.LaptopRevoked);
            var forged = l7 with { Members = p.H.Members };
            var before = pc.HistoryState;
            var got = await pc.AcceptAsync(forged.ToWire(), Array.Empty<byte[]>(), laptop.History.Append(RegistryRef.Of(forged)).ToList());
            Expect(got == RegistryDecision.BadSignature, $"a forged registry: {got}");
            Expect(told.Count == 0 && pc.HistoryState == before, "the history of a forged registry was taken for true");

            await HandshakeAsync(p.Pc, pc, p.Laptop, laptop, "the PC and the laptop");
            ExpectTold(told, p.Pc5, p.Laptop6, 4, "the PC, from the laptop");
        }

        /// <summary>
        /// Devices remember 32 registries. A PC that was away for longer is told that its change is gone (the tablet is a member again), without a guess
        /// where the lines parted. A device that was only behind is told nothing, then or when it meets the watch first.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task LateFork_LongAway_AndOnlyBehind()
        {
            var p = await NewPartedHiveAsync();
            var laptop = await LaptopAsync(p);
            var watch = await PairedWatchAsync(p, laptop);
            foreach (var (held, what) in new[] { (p.Common, "a device at the last common one"), (p.Common.Append(p.Laptop5).ToArray(), "a device on the laptop's line") })
            {
                var behind = await WitnessAsync(p.S, held);
                var toldBehind = Forks(behind);
                await HandshakeAsync(p.H.D, behind, p.Watch, watch, $"{what} and the watch");
                await HandshakeAsync(p.H.D, behind, p.Laptop, laptop, $"{what} and the laptop");
                Expect(toldBehind.Count == 0, $"{what} was told {toldBehind.Count} times of a dropped change");
                Expect(behind.ExportTrustState()[0] == RegistryVerifier.TrustStateFormatWithProof, $"{what} still has something unsettled");
            }

            for (ulong seq = 7; seq <= 40; seq++) await ExpectDecision(laptop, (await SignAsync(p.S, p.Laptop, seq, p.AfterLaptop, p.Owners, p.LaptopRevoked)).ToWire(), RegistryDecision.Accepted, $"test setup: registry {seq}");
            Expect(laptop.History.Count == RegistryVerifier.MaxHistory && laptop.History[0].Seq > 5, $"test setup: the laptop remembers {laptop.History.Count} registries from {laptop.History[0].Seq} on");
            var pc = await WitnessAsync(p.S, p.Common.Append(p.Pc5).ToArray());
            var told = Forks(pc);
            await HandshakeAsync(p.Pc, pc, p.Laptop, laptop, "the PC, long away, and the laptop");
            ExpectTold(told, p.Pc5, laptop.Current!, null, "the PC, long away");
            var away = await WitnessAsync(p.S, p.Common);
            var toldAway = Forks(away);
            await HandshakeAsync(p.H.D, away, p.Laptop, laptop, "a device that was long away and the laptop");
            Expect(toldAway.Count == 0, $"a device that was only away was told {toldAway.Count} times of a dropped change");
        }
    }
}
