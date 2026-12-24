using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>
    /// Owner takeover (co-owner recovery), PLAN-Swarm "Owner takeover": a co-owner promotes itself to root when the root key is
    /// lost; hardened by Data (no ping-pong, loud forks that only valid rivals raise, binding to the authorising registry) and
    /// shaped by Lore (person-chosen resolution, one versioned trust-state blob).
    /// </summary>
    public abstract partial class SwarmTestBase
    {
        private sealed record TakeoverHive(SwarmKey Root, SwarmKey CoOwner, byte[] HiveId, RegistryVerifier Device, SwarmRegistry R1);

        /// <summary>A hive whose seq-1 registry (signed by the root) lists the root and a co-owner; the device has accepted it.</summary>
        private async Task<TakeoverHive> NewTakeoverHiveAsync(SwarmRevocation[]? revocations = null)
        {
            var h = await NewHiveAsync();
            var co = await SwarmKey.GenerateAsync(Crypto);
            var r1 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(h.Root), Owner(co) }, revocations ?? NoRevocations);
            await ExpectDecision(h.Device, r1.ToWire(), RegistryDecision.Accepted, "root lists a co-owner");
            return new TakeoverHive(h.Root, co, h.HiveId, h.Device, r1);
        }

        private async Task ExpectRotation(RegistryVerifier v, RootRotation rotation, RegistryDecision expected, string why)
        {
            var got = await v.AcceptRootRotationAsync(rotation.ToWire());
            Expect(got == expected, $"{why}: expected {expected}, got {got}");
        }

        /// <summary>A co-owner takes over: the pin moves to it, it signs the next registry as root, and the old root is refused.</summary>
        [TestMethod]
        public async Task Takeover_CoOwner_Accepted_NewRootSigns()
        {
            var t = await NewTakeoverHiveAsync();
            RootRotation? rotated = null;
            t.Device.RootRotated += r => rotated = r;
            var takeover = await RootRotation.CreateTakeoverAsync(t.CoOwner, t.HiveId, t.Root.PublicKey, 1, 1);
            await ExpectRotation(t.Device, takeover, RegistryDecision.Accepted, "the co-owner takes over");
            Expect(t.Device.PinnedRoot.AsSpan().SequenceEqual(t.CoOwner.PublicKey), "the pin did not move to the co-owner");
            Expect(rotated != null && rotated.SameAs(takeover), "RootRotated was not raised with the takeover");
            var r2 = await SwarmRegistry.CreateSignedAsync(t.CoOwner, t.HiveId, 2, Array.Empty<SwarmMember>(), new[] { Owner(t.CoOwner) },
                new[] { new SwarmRevocation(t.Root.PublicKey, 2, "lost") });
            await ExpectDecision(t.Device, r2.ToWire(), RegistryDecision.Accepted, "the new root signs, revoking the lost root");
            var fromOld = await SwarmRegistry.CreateSignedAsync(t.Root, t.HiveId, 3, Array.Empty<SwarmMember>(), new[] { Owner(t.Root) }, NoRevocations);
            await ExpectDecision(t.Device, fromOld.ToWire(), RegistryDecision.SignerRevoked, "the old root signs after the takeover");
        }

        /// <summary>
        /// Takeovers that must fail: by a stranger, by a revoked owner, one naming a new root other than its signer, and one whose
        /// signature does not verify. The pin never moves.
        /// </summary>
        [TestMethod]
        public async Task Takeover_Refused_StrangerRevokedOwnerOtherNewRootBadSignature()
        {
            var t = await NewTakeoverHiveAsync();
            var stranger = await SwarmKey.GenerateAsync(Crypto);
            await ExpectRotation(t.Device, await RootRotation.CreateTakeoverAsync(stranger, t.HiveId, t.Root.PublicKey, 1, 1), RegistryDecision.SignerNotAuthorized, "a stranger takes over");

            var other = new RootRotation(t.HiveId, t.Root.PublicKey, stranger.PublicKey, 1, Array.Empty<byte>(), t.CoOwner.PublicKey, 1);
            other = other with { Signature = await t.CoOwner.SignAsync(other.ToSignedBytes()) };
            await ExpectRotation(t.Device, other, RegistryDecision.SignerNotAuthorized, "a co-owner hands the root to someone else");

            var real = await RootRotation.CreateTakeoverAsync(t.CoOwner, t.HiveId, t.Root.PublicKey, 1, 1);
            await ExpectRotation(t.Device, real with { Signature = (byte[])t.R1.Signature.Clone() }, RegistryDecision.BadSignature, "a takeover with a wrong signature");
            Expect(t.Device.PinnedRoot.AsSpan().SequenceEqual(t.Root.PublicKey), "a refused takeover moved the pin");

            var revoked = await NewTakeoverHiveAsync();
            var r2 = await SwarmRegistry.CreateSignedAsync(revoked.Root, revoked.HiveId, 2, Array.Empty<SwarmMember>(), new[] { Owner(revoked.Root), Owner(revoked.CoOwner) },
                new[] { new SwarmRevocation(revoked.CoOwner.PublicKey, 2, "lost") });
            await ExpectDecision(revoked.Device, r2.ToWire(), RegistryDecision.Accepted, "the root revokes the co-owner");
            await ExpectRotation(revoked.Device, await RootRotation.CreateTakeoverAsync(revoked.CoOwner, revoked.HiveId, revoked.Root.PublicKey, 1, 1),
                RegistryDecision.SignerRevoked, "a takeover by an owner a NEWER registry revoked (authorised at seq 1)");
        }

        /// <summary>After a takeover the old root cannot take the root straight back (Data: no ping-pong).</summary>
        [TestMethod]
        public async Task Takeover_OldRootCannotTakeBack()
        {
            var t = await NewTakeoverHiveAsync();
            await ExpectRotation(t.Device, await RootRotation.CreateTakeoverAsync(t.CoOwner, t.HiveId, t.Root.PublicKey, 1, 1), RegistryDecision.Accepted, "the co-owner takes over");
            await ExpectRotation(t.Device, await RootRotation.CreateTakeoverAsync(t.Root, t.HiveId, t.CoOwner.PublicKey, 2, 1), RegistryDecision.SignerRevoked, "the old root takes over back");
            var fromOld = await SwarmRegistry.CreateSignedAsync(t.Root, t.HiveId, 2, Array.Empty<SwarmMember>(), new[] { Owner(t.Root), Owner(t.CoOwner) }, NoRevocations);
            await ExpectDecision(t.Device, fromOld.ToWire(), RegistryDecision.SignerRevoked, "the old root signs a registry as a co-owner");
            Expect(t.Device.PinnedRoot.AsSpan().SequenceEqual(t.CoOwner.PublicKey), "the pin left the co-owner");
        }

        /// <summary>
        /// A fork (Data): after a takeover, a VALID rival out of the same old root (the thief holding it re-pins to its own key)
        /// raises the conflict once and freezes registries and rotations. Junk rivals (a stranger's, a bad signature) are
        /// refused WITHOUT a conflict, or anyone could freeze a hive.
        /// </summary>
        [TestMethod]
        public async Task Takeover_Fork_OnlyValidRivalRaisesConflict()
        {
            var t = await NewTakeoverHiveAsync();
            var conflicts = 0;
            t.Device.RotationConflicted += _ => conflicts++;
            await ExpectRotation(t.Device, await RootRotation.CreateTakeoverAsync(t.CoOwner, t.HiveId, t.Root.PublicKey, 1, 1), RegistryDecision.Accepted, "the co-owner takes over");
            var thief = await SwarmKey.GenerateAsync(Crypto);

            await ExpectRotation(t.Device, await RootRotation.CreateTakeoverAsync(thief, t.HiveId, t.Root.PublicKey, 1, 1), RegistryDecision.SignerNotAuthorized, "a stranger's rival");
            var rival = await RootRotation.CreateSignedAsync(t.Root, t.HiveId, thief.PublicKey, 1);
            await ExpectRotation(t.Device, rival with { Signature = (byte[])t.R1.Signature.Clone() }, RegistryDecision.BadSignature, "a badly signed rival");
            Expect(conflicts == 0 && !t.Device.IsConflicted, "a junk rival raised a conflict");

            await ExpectRotation(t.Device, rival, RegistryDecision.Conflict, "the old root key's rival rotation");
            await ExpectRotation(t.Device, rival, RegistryDecision.Conflict, "the same rival again");
            Expect(conflicts == 1 && t.Device.IsConflicted, $"expected one conflict, got {conflicts}");
            Expect(t.Device.PinnedRoot.AsSpan().SequenceEqual(t.CoOwner.PublicKey), "the rival moved the pin");
            var r2 = await SwarmRegistry.CreateSignedAsync(t.CoOwner, t.HiveId, 2, Array.Empty<SwarmMember>(), new[] { Owner(t.CoOwner) }, NoRevocations);
            await ExpectDecision(t.Device, r2.ToWire(), RegistryDecision.Conflicted, "a registry while conflicted");
            var later = await RootRotation.CreateSignedAsync(t.CoOwner, t.HiveId, (await SwarmKey.GenerateAsync(Crypto)).PublicKey, 2);
            await ExpectRotation(t.Device, later, RegistryDecision.Conflicted, "a rotation while conflicted");
        }

        /// <summary>
        /// A takeover bound to a registry the device does not have yet is held (NeedRegistry) and accepted once that registry
        /// arrives. Two held takeovers by two different owners that both become valid are two owners taking over at once: the
        /// first is accepted, the second raises the conflict.
        /// </summary>
        [TestMethod]
        public async Task Takeover_NeedRegistry_HeldThenAccepted_TwoOwnersConflict()
        {
            var h = await NewHiveAsync();
            var b = await SwarmKey.GenerateAsync(Crypto);
            var c = await SwarmKey.GenerateAsync(Crypto);
            var r1 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(h.Root) }, NoRevocations);
            await ExpectDecision(h.Device, r1.ToWire(), RegistryDecision.Accepted, "root only");
            var r2 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 2, Array.Empty<SwarmMember>(), new[] { Owner(h.Root), Owner(b), Owner(c) }, NoRevocations);
            var tb = await RootRotation.CreateTakeoverAsync(b, h.HiveId, h.Root.PublicKey, 1, 2);
            await ExpectRotation(h.Device, tb, RegistryDecision.NeedRegistry, "b's takeover before r2");
            await ExpectRotation(h.Device, await RootRotation.CreateTakeoverAsync(c, h.HiveId, h.Root.PublicKey, 1, 2), RegistryDecision.NeedRegistry, "c's takeover before r2");
            Expect(h.Device.PinnedRoot.AsSpan().SequenceEqual(h.Root.PublicKey), "a held takeover moved the pin");
            await ExpectDecision(h.Device, r2.ToWire(), RegistryDecision.Accepted, "r2 arrives");
            Expect(h.Device.RotationChain.Count == 1 && h.Device.IsConflicted, $"two held takeovers: chain {h.Device.RotationChain.Count}, conflicted {h.Device.IsConflicted}");
        }

        /// <summary>
        /// The held set cannot be abused (Data): a badly signed or other-root takeover is not held, strangers' self-signed takeovers
        /// fill it only up to its cap, and a co-owner the device already knows still gets in. When the registry arrives the
        /// co-owner's takeover wins and the strangers' are refused with no conflict.
        /// </summary>
        [TestMethod]
        public async Task Takeover_NeedRegistry_StrangersCannotDisplaceAnOwner()
        {
            var t = await NewTakeoverHiveAsync();   // r1 lists the root and the co-owner
            var r2 = await SwarmRegistry.CreateSignedAsync(t.Root, t.HiveId, 2, Array.Empty<SwarmMember>(), new[] { Owner(t.Root), Owner(t.CoOwner) }, NoRevocations);
            var forged = await RootRotation.CreateTakeoverAsync(t.CoOwner, t.HiveId, t.Root.PublicKey, 1, 2);
            await ExpectRotation(t.Device, forged with { Signature = (byte[])t.R1.Signature.Clone() }, RegistryDecision.BadSignature, "a badly signed takeover is not held");
            for (int i = 0; i < 6; i++)
            {
                var junk = await SwarmKey.GenerateAsync(Crypto);
                await ExpectRotation(t.Device, await RootRotation.CreateTakeoverAsync(junk, t.HiveId, t.Root.PublicKey, 1, 2), RegistryDecision.NeedRegistry, $"stranger {i}");
            }
            var real = await RootRotation.CreateTakeoverAsync(t.CoOwner, t.HiveId, t.Root.PublicKey, 1, 2);
            await ExpectRotation(t.Device, real, RegistryDecision.NeedRegistry, "the co-owner's takeover with the set full of strangers");
            await ExpectDecision(t.Device, r2.ToWire(), RegistryDecision.Accepted, "r2 arrives");
            Expect(t.Device.PinnedRoot.AsSpan().SequenceEqual(t.CoOwner.PublicKey), "the co-owner's held takeover was displaced by strangers");
            Expect(!t.Device.IsConflicted, "a stranger's held takeover raised a conflict");
        }

        /// <summary>
        /// A rival takeover bound to a registry NEWER than this device's era for that root still raises the conflict when its
        /// authorising registry comes with it (Data: otherwise two takeovers citing different registries split the hive silently).
        /// </summary>
        [TestMethod]
        public async Task Takeover_RivalBoundToNewerRegistry_StillConflicts()
        {
            var h = await NewHiveAsync();
            var c1 = await SwarmKey.GenerateAsync(Crypto);
            var c2 = await SwarmKey.GenerateAsync(Crypto);
            var owners = new[] { Owner(h.Root), Owner(c1), Owner(c2) };
            var r5 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 5, Array.Empty<SwarmMember>(), owners, NoRevocations);
            var r6 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 6, Array.Empty<SwarmMember>(), owners, NoRevocations);
            await ExpectDecision(h.Device, r5.ToWire(), RegistryDecision.Accepted, "X has r5");
            await ExpectRotation(h.Device, await RootRotation.CreateTakeoverAsync(c2, h.HiveId, h.Root.PublicKey, 1, 5), RegistryDecision.Accepted, "C2 takes over citing r5");
            var c1Takeover = await RootRotation.CreateTakeoverAsync(c1, h.HiveId, h.Root.PublicKey, 1, 6);
            var got = await h.Device.AcceptRootRotationAsync(c1Takeover.ToWire(), r6.ToWire());
            Expect(got == RegistryDecision.Conflict && h.Device.IsConflicted, $"C1's takeover citing r6 (supplied): expected Conflict, got {got}");
        }

        /// <summary>
        /// After an owner resolves a conflict out of a root, a thief holding that root key cannot freeze the hive again with a
        /// fresh rival (Data): any other rotation out of it is Refused, with no new conflict, also after a restart.
        /// </summary>
        [TestMethod]
        public async Task Takeover_ResolvedRoot_FreshRivalRefusedNoRefreeze()
        {
            var t = await NewTakeoverHiveAsync();
            var takeover = await RootRotation.CreateTakeoverAsync(t.CoOwner, t.HiveId, t.Root.PublicKey, 1, 1);
            await ExpectRotation(t.Device, takeover, RegistryDecision.Accepted, "the co-owner takes over");
            await ExpectRotation(t.Device, await RootRotation.CreateSignedAsync(t.Root, t.HiveId, (await SwarmKey.GenerateAsync(Crypto)).PublicKey, 1), RegistryDecision.Conflict, "the thief's first rival");
            await t.Device.ResolveConflictAsync(takeover);
            var fresh = await RootRotation.CreateSignedAsync(t.Root, t.HiveId, (await SwarmKey.GenerateAsync(Crypto)).PublicKey, 1);
            await ExpectRotation(t.Device, fresh, RegistryDecision.Refused, "a fresh rival out of the resolved root");
            Expect(!t.Device.IsConflicted, "a fresh rival re-froze the hive");
            var restored = await RegistryVerifier.RestoreAsync(Crypto, t.HiveId, t.Device.ExportTrustState(), t.Root.PublicKey);
            await ExpectRotation(restored, await RootRotation.CreateSignedAsync(t.Root, t.HiveId, (await SwarmKey.GenerateAsync(Crypto)).PublicKey, 1), RegistryDecision.Refused, "a fresh rival after a restart");
            Expect(!restored.IsConflicted, "a fresh rival re-froze the restored member");
        }

        /// <summary>
        /// Restore checks what it reads (Data): a chain that does not start at the hive's original root, and a conflict contender
        /// whose signature was damaged, are refused.
        /// </summary>
        [TestMethod]
        public async Task Takeover_Restore_ChecksChainAndConflictSignatures()
        {
            var t = await NewTakeoverHiveAsync();
            await ExpectRotation(t.Device, await RootRotation.CreateTakeoverAsync(t.CoOwner, t.HiveId, t.Root.PublicKey, 1, 1), RegistryDecision.Accepted, "the co-owner takes over");
            var blob = t.Device.ExportTrustState();
            var stranger = await SwarmKey.GenerateAsync(Crypto);
            Exception? wrongStart = null;
            try { await RegistryVerifier.RestoreAsync(Crypto, t.HiveId, blob, stranger.PublicKey); } catch (CanonicalFormatException ex) { wrongStart = ex; }
            Expect(wrongStart != null, "a chain not starting at the given original root was accepted");
            await RegistryVerifier.RestoreAsync(Crypto, t.HiveId, blob, t.Root.PublicKey); // the right root restores

            await ExpectRotation(t.Device, await RootRotation.CreateSignedAsync(t.Root, t.HiveId, stranger.PublicKey, 1), RegistryDecision.Conflict, "a rival");
            var conflicted = t.Device.ExportTrustState();
            conflicted[^1] ^= 0x5A; // the last bytes are the rival contender's signature
            Exception? damaged = null;
            try { await RegistryVerifier.RestoreAsync(Crypto, t.HiveId, conflicted, t.Root.PublicKey); } catch (CanonicalFormatException ex) { damaged = ex; }
            Expect(damaged != null, "a damaged conflict contender was accepted");
        }

        /// <summary>
        /// A conflict survives a restart (Data, add a) and a restored member stays frozen (Lore). Resolving it on the device keeps
        /// the chosen rotation, refuses the loser from then on (also after another restart), and raises ConflictResolved.
        /// </summary>
        [TestMethod]
        public async Task Takeover_Conflict_SurvivesRestore_ThenResolve()
        {
            var t = await NewTakeoverHiveAsync();
            var takeover = await RootRotation.CreateTakeoverAsync(t.CoOwner, t.HiveId, t.Root.PublicKey, 1, 1);
            await ExpectRotation(t.Device, takeover, RegistryDecision.Accepted, "the co-owner takes over");
            var thief = await SwarmKey.GenerateAsync(Crypto);
            var rival = await RootRotation.CreateSignedAsync(t.Root, t.HiveId, thief.PublicKey, 1);
            await ExpectRotation(t.Device, rival, RegistryDecision.Conflict, "the thief's rival");

            var restored = await RegistryVerifier.RestoreAsync(Crypto, t.HiveId, t.Device.ExportTrustState());
            Expect(restored.IsConflicted, "the restored member forgot the conflict");
            var r2 = await SwarmRegistry.CreateSignedAsync(t.CoOwner, t.HiveId, 2, Array.Empty<SwarmMember>(), new[] { Owner(t.CoOwner) },
                new[] { new SwarmRevocation(t.Root.PublicKey, 2, "lost"), new SwarmRevocation(thief.PublicKey, 2, "thief") });
            await ExpectDecision(restored, r2.ToWire(), RegistryDecision.Conflicted, "the takeover's registry on a restored, conflicted member");
            Expect(restored.Conflict!.Accepted.ComparisonCode != restored.Conflict.Rival.ComparisonCode, "the contenders' codes are equal");
            Expect(System.Text.RegularExpressions.Regex.IsMatch(takeover.ComparisonCode, "^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$"), $"unexpected code format {takeover.ComparisonCode}");

            RootRotation? kept = null;
            restored.ConflictResolved += (_, k) => kept = k;
            await restored.ResolveConflictAsync(takeover);
            Expect(!restored.IsConflicted && kept != null && kept.SameAs(takeover), "the resolution did not settle on the takeover");
            Expect(restored.PinnedRoot.AsSpan().SequenceEqual(t.CoOwner.PublicKey), "the pin is not the chosen root");
            await ExpectRotation(restored, rival, RegistryDecision.Refused, "the loser re-delivered"); Expect(restored.RefusedRotations.Count == 1 && restored.RefusedRotations[0].SameAs(rival), "the loser was not recorded as refused");
            await ExpectDecision(restored, r2.ToWire(), RegistryDecision.Accepted, "the chosen root's registry");
            var again = await RegistryVerifier.RestoreAsync(Crypto, t.HiveId, restored.ExportTrustState());
            Expect(!again.IsConflicted && again.Current!.Seq == 2, $"the second restore: conflicted {again.IsConflicted}, seq {again.Current?.Seq}");
            await ExpectRotation(again, rival, RegistryDecision.Refused, "the loser after a second restore");
        }

        /// <summary>Choosing the rival re-pins to it and falls back to the registry current before the fork.</summary>
        [TestMethod]
        public async Task Takeover_Conflict_ResolveToRival_RepinsAndFallsBack()
        {
            var t = await NewTakeoverHiveAsync();
            var takeover = await RootRotation.CreateTakeoverAsync(t.CoOwner, t.HiveId, t.Root.PublicKey, 1, 1);
            await ExpectRotation(t.Device, takeover, RegistryDecision.Accepted, "the co-owner takes over");
            var r2 = await SwarmRegistry.CreateSignedAsync(t.CoOwner, t.HiveId, 2, Array.Empty<SwarmMember>(), new[] { Owner(t.CoOwner) }, NoRevocations);
            await ExpectDecision(t.Device, r2.ToWire(), RegistryDecision.Accepted, "the co-owner's registry");
            var other = await SwarmKey.GenerateAsync(Crypto);
            var rival = await RootRotation.CreateSignedAsync(t.Root, t.HiveId, other.PublicKey, 1);
            await ExpectRotation(t.Device, rival, RegistryDecision.Conflict, "the rival");
            await t.Device.ResolveConflictAsync(rival);
            Expect(t.Device.PinnedRoot.AsSpan().SequenceEqual(other.PublicKey), "the pin is not the chosen rival");
            Expect(t.Device.Current!.Seq == 1, $"the registry did not fall back to the one before the fork (seq {t.Device.Current.Seq})");
            await ExpectRotation(t.Device, takeover, RegistryDecision.Refused, "the losing takeover re-delivered");
        }

        /// <summary>Two contenders with the same new root have the same comparison code: resolving by code is refused (Data).</summary>
        [TestMethod]
        public async Task Takeover_Conflict_EqualCodesRefused()
        {
            var t = await NewTakeoverHiveAsync();
            await ExpectRotation(t.Device, await RootRotation.CreateTakeoverAsync(t.CoOwner, t.HiveId, t.Root.PublicKey, 1, 1), RegistryDecision.Accepted, "the co-owner takes over");
            var sameNewRoot = await RootRotation.CreateSignedAsync(t.Root, t.HiveId, t.CoOwner.PublicKey, 1);
            await ExpectRotation(t.Device, sameNewRoot, RegistryDecision.Conflict, "a root rotation to the same new root");
            Exception? refused = null;
            try { await t.Device.ResolveConflictAsync(sameNewRoot); } catch (InvalidOperationException ex) { refused = ex; }
            Expect(refused != null && t.Device.IsConflicted, "a conflict between equal codes was resolved by code");
        }

        // ------------------------------------------------------------------ over real connections

        private sealed record TakeoverSwarm(SwarmKey Root, SwarmKey CoOwner, byte[] HiveId, SwarmKey DeviceA, SwarmKey DeviceB, SwarmRegistry R1);

        /// <summary>A hive whose seq-1 registry lists the root and a co-owner as owners and two member devices.</summary>
        private async Task<TakeoverSwarm> NewTakeoverSwarmAsync()
        {
            var root = await SwarmKey.GenerateAsync(Crypto);
            var co = await SwarmKey.GenerateAsync(Crypto);
            var hive = await SwarmKey.HiveIdAsync(Crypto, root.PublicKey);
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var r1 = await SwarmRegistry.CreateSignedAsync(root, hive, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) }, new[] { Owner(root), Owner(co) }, NoRevocations);
            return new TakeoverSwarm(root, co, hive, a, b, r1);
        }

        private async Task<RegistryVerifier> MemberVerifierAsync(TakeoverSwarm s)
        {
            var v = new RegistryVerifier(Crypto, s.HiveId, s.Root.PublicKey);
            var d = await v.AcceptAsync(s.R1.ToWire());
            if (d != RegistryDecision.Accepted) throw new Exception($"test setup: r1 rejected ({d})");
            return v;
        }

        /// <summary>
        /// A member that was offline during the takeover catches up in one handshake with a member that saw it: it accepts the
        /// rotation (judged against its own registry, which lists the co-owner), re-pins, then takes the new root's registry.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Takeover_OfflineMember_CatchesUpByHandshake()
        {
            var s = await NewTakeoverSwarmAsync();
            var va = await MemberVerifierAsync(s);
            var vb = await MemberVerifierAsync(s);
            var takeover = await RootRotation.CreateTakeoverAsync(s.CoOwner, s.HiveId, s.Root.PublicKey, 1, 1);
            Expect(await vb.AcceptRootRotationAsync(takeover.ToWire()) == RegistryDecision.Accepted, "b did not accept the takeover");
            var r2 = await SwarmRegistry.CreateSignedAsync(s.CoOwner, s.HiveId, 2, new[] { Member(s.DeviceA.PublicKey), Member(s.DeviceB.PublicKey) },
                new[] { Owner(s.CoOwner) }, new[] { new SwarmRevocation(s.Root.PublicKey, 2, "lost") });
            Expect(await vb.AcceptAsync(r2.ToWire()) == RegistryDecision.Accepted, "b did not accept the new root's registry");

            using var link = await ConnectAsync();
            var ra = new SwarmHandshake(Crypto, s.DeviceA, va).RunAsync(link.A);
            var rb = new SwarmHandshake(Crypto, s.DeviceB, vb).RunAsync(link.B);
            var (resA, resB) = (await ra, await rb);
            Expect(resA.Succeeded, $"a failed: {resA.Failure} ({resA.Detail})");
            Expect(resB.Succeeded, $"b failed: {resB.Failure} ({resB.Detail})");
            Expect(va.PinnedRoot.AsSpan().SequenceEqual(s.CoOwner.PublicKey), "a did not follow the takeover");
            Expect(va.Current!.Seq == 2 && va.Current.IsRevoked(s.Root.PublicKey), $"a's registry is seq {va.Current.Seq}, expected the new root's seq 2");
        }

        /// <summary>Two members that each accepted a different takeover out of the same root meet: BOTH detect the fork (Data).</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Takeover_DivergedMembers_BothDetectTheFork()
        {
            var s = await NewTakeoverSwarmAsync();
            var va = await MemberVerifierAsync(s);
            var vb = await MemberVerifierAsync(s);
            Expect(await va.AcceptRootRotationAsync((await RootRotation.CreateTakeoverAsync(s.CoOwner, s.HiveId, s.Root.PublicKey, 1, 1)).ToWire()) == RegistryDecision.Accepted, "a's takeover");
            var thief = await SwarmKey.GenerateAsync(Crypto);
            Expect(await vb.AcceptRootRotationAsync((await RootRotation.CreateSignedAsync(s.Root, s.HiveId, thief.PublicKey, 1)).ToWire()) == RegistryDecision.Accepted, "b's rotation");

            using var link = await ConnectAsync();
            var ra = new SwarmHandshake(Crypto, s.DeviceA, va).RunAsync(link.A);
            var rb = new SwarmHandshake(Crypto, s.DeviceB, vb).RunAsync(link.B);
            var (resA, resB) = (await ra, await rb);
            ExpectFailure(resA, HandshakeFailure.RotationConflict, "a");
            ExpectFailure(resB, HandshakeFailure.RotationConflict, "b");
            Expect(va.IsConflicted && vb.IsConflicted, $"conflicted: a {va.IsConflicted}, b {vb.IsConflicted}");
        }

        /// <summary>
        /// Finding 1 over a real handshake: one member followed C2's takeover (citing r1), the other C1's (citing r2, which the
        /// first lacks). The Rotations frame carries r2 with C1's takeover, so BOTH detect the fork (Data).
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Takeover_DivergedOnDifferentRegistries_BothDetectTheFork()
        {
            var s = await NewTakeoverSwarmAsync();      // r1 owners: root, CoOwner
            var c1 = await SwarmKey.GenerateAsync(Crypto);
            var r2 = await SwarmRegistry.CreateSignedAsync(s.Root, s.HiveId, 2, new[] { Member(s.DeviceA.PublicKey), Member(s.DeviceB.PublicKey) },
                new[] { Owner(s.Root), Owner(s.CoOwner), Owner(c1) }, NoRevocations);
            var va = await MemberVerifierAsync(s);
            var vb = await MemberVerifierAsync(s);
            Expect(await va.AcceptRootRotationAsync((await RootRotation.CreateTakeoverAsync(s.CoOwner, s.HiveId, s.Root.PublicKey, 1, 1)).ToWire()) == RegistryDecision.Accepted, "a follows the co-owner");
            Expect(await vb.AcceptAsync(r2.ToWire()) == RegistryDecision.Accepted, "b has r2");
            Expect(await vb.AcceptRootRotationAsync((await RootRotation.CreateTakeoverAsync(c1, s.HiveId, s.Root.PublicKey, 1, 2)).ToWire()) == RegistryDecision.Accepted, "b follows c1");
            using var link = await ConnectAsync();
            var ra = new SwarmHandshake(Crypto, s.DeviceA, va).RunAsync(link.A);
            var rb = new SwarmHandshake(Crypto, s.DeviceB, vb).RunAsync(link.B);
            var (resA, resB) = (await ra, await rb);
            ExpectFailure(resA, HandshakeFailure.RotationConflict, "a");
            ExpectFailure(resB, HandshakeFailure.RotationConflict, "b");
            Expect(va.IsConflicted && vb.IsConflicted, $"conflicted: a {va.IsConflicted}, b {vb.IsConflicted}");
        }

        /// <summary>
        /// Handshake version 3 refuses a version 2 peer cleanly and typed on both sides: the new side reports VersionTooOld, the
        /// old side LocalVersionTooOld ("this device needs an update"), never Malformed (Data, Lore).
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Takeover_Handshake_OldVersionPeer_TypedRefusalBothSides()
        {
            var s = await NewTakeoverSwarmAsync();
            using var link = await ConnectAsync();
            var ra = new SwarmHandshake(Crypto, s.DeviceA, await MemberVerifierAsync(s)).RunAsync(link.A);
            var rb = new SwarmHandshake(Crypto, s.DeviceB, await MemberVerifierAsync(s)) { AnnouncedVersion = 2 }.RunAsync(link.B);
            var (resA, resB) = (await ra, await rb);
            ExpectFailure(resA, HandshakeFailure.VersionTooOld, "the new side");
            ExpectFailure(resB, HandshakeFailure.LocalVersionTooOld, "the old side");
        }

        /// <summary>
        /// A device paired AFTER a takeover (pinned to the new root, no chain of its own) handshakes with a member that holds the chain
        /// [old root -> new root]: it takes that history in (Lore: before, it judged the first link as its own rotation, refused it,
        /// and failed every such handshake). It then refuses the superseded old root, sees a rival out of it as a fork, and a restart
        /// of it keeps the history.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Takeover_DevicePairedAfterTakeover_TakesHistoryAndConnects()
        {
            var s = await NewTakeoverSwarmAsync();              // r1 by the root: owners root + co-owner; members A, B
            var e = await SwarmKey.GenerateAsync(Crypto);        // the device paired after the takeover (handshakes as DeviceB's peer)
            var va = await MemberVerifierAsync(s);
            Expect(await va.AcceptRootRotationAsync((await RootRotation.CreateTakeoverAsync(s.CoOwner, s.HiveId, s.Root.PublicKey, 1, 1)).ToWire()) == RegistryDecision.Accepted, "A's takeover");
            var r2 = await SwarmRegistry.CreateSignedAsync(s.CoOwner, s.HiveId, 2, new[] { Member(s.DeviceA.PublicKey), Member(e.PublicKey) }, new[] { Owner(s.CoOwner) }, NoRevocations);
            Expect(await va.AcceptAsync(r2.ToWire()) == RegistryDecision.Accepted, "A's new-root registry");
            var ve = new RegistryVerifier(Crypto, s.HiveId, s.CoOwner.PublicKey);   // the invite pinned the CURRENT root
            Expect(await ve.AcceptAsync(r2.ToWire()) == RegistryDecision.Accepted && ve.RotationChain.Count == 0, "E's pairing state");

            using var link = await ConnectAsync();
            var ra = new SwarmHandshake(Crypto, s.DeviceA, va).RunAsync(link.A);
            var re = new SwarmHandshake(Crypto, e, ve).RunAsync(link.B);
            var (resA, resE) = (await ra, await re);
            Expect(resA.Succeeded && resE.Succeeded, $"A {resA.Failure} ({resA.Detail}); E {resE.Failure} ({resE.Detail})");
            Expect(ve.RotationChain.Count == 1 && ve.PinnedRoot.AsSpan().SequenceEqual(s.CoOwner.PublicKey), $"E's chain {ve.RotationChain.Count}, pin moved {!ve.PinnedRoot.AsSpan().SequenceEqual(s.CoOwner.PublicKey)}");

            var fromOld = await SwarmRegistry.CreateSignedAsync(s.Root, s.HiveId, 3, Array.Empty<SwarmMember>(), new[] { Owner(s.Root) }, NoRevocations);
            await ExpectDecision(ve, fromOld.ToWire(), RegistryDecision.SignerRevoked, "the superseded old root signs at E");
            var restored = await RegistryVerifier.RestoreAsync(Crypto, s.HiveId, ve.ExportTrustState(), s.CoOwner.PublicKey);
            Expect(restored.RotationChain.Count == 1, "E's restart lost the history");
            Exception? wrongRoot = null;
            try { await RegistryVerifier.RestoreAsync(Crypto, s.HiveId, ve.ExportTrustState(), (await SwarmKey.GenerateAsync(Crypto)).PublicKey); } catch (CanonicalFormatException ex) { wrongRoot = ex; }
            Expect(wrongRoot != null, "a restore with an unrelated original root was accepted");
            var rival = await RootRotation.CreateSignedAsync(s.Root, s.HiveId, (await SwarmKey.GenerateAsync(Crypto)).PublicKey, 1);
            await ExpectRotation(ve, rival, RegistryDecision.Conflict, "a rival out of the old root at E");
        }

        /// <summary>History is checked (AcceptHistoryAsync): a forged link, or links that do not join up, are not taken.</summary>
        [TestMethod]
        public async Task Takeover_History_ForgedOrBrokenChainRefused()
        {
            var t = await NewTakeoverHiveAsync();
            var takeover = await RootRotation.CreateTakeoverAsync(t.CoOwner, t.HiveId, t.Root.PublicKey, 1, 1);
            var fresh = new RegistryVerifier(Crypto, t.HiveId, t.CoOwner.PublicKey);
            var forged = takeover with { Signature = (byte[])t.R1.Signature.Clone() };
            Expect(await fresh.AcceptHistoryAsync(new[] { (forged.ToWire(), t.R1.ToWire()) }) == 0 && fresh.RotationChain.Count == 0, "a forged history link was taken");
            var other = await SwarmKey.GenerateAsync(Crypto);
            var unrelated = await RootRotation.CreateSignedAsync(other, t.HiveId, (await SwarmKey.GenerateAsync(Crypto)).PublicKey, 1);
            Expect(await fresh.AcceptHistoryAsync(new[] { (unrelated.ToWire(), Array.Empty<byte>()), (takeover.ToWire(), t.R1.ToWire()) }) == 0, "history that does not join up was taken");
            Expect(await fresh.AcceptHistoryAsync(new[] { (takeover.ToWire(), t.R1.ToWire()) }) == 1 && fresh.RotationChain.Count == 1, "valid history was not taken");
        }

        /// <summary>After a takeover, the new root pairs a new device: the invite carries the NEW root, which the device pins.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Takeover_PairNewDeviceAfterTakeover()
        {
            var s = await NewTakeoverSwarmAsync();
            var owner = await MemberVerifierAsync(s);
            Expect(await owner.AcceptRootRotationAsync((await RootRotation.CreateTakeoverAsync(s.CoOwner, s.HiveId, s.Root.PublicKey, 1, 1)).ToWire()) == RegistryDecision.Accepted, "the takeover");
            var r2 = await SwarmRegistry.CreateSignedAsync(s.CoOwner, s.HiveId, 2,
                new[] { new SwarmMember(s.CoOwner.PublicKey, SwarmRole.Owner, 100, "new root", 1) }, new[] { Owner(s.CoOwner) }, new[] { new SwarmRevocation(s.Root.PublicKey, 2, "lost") });
            Expect(await owner.AcceptAsync(r2.ToWire()) == RegistryDecision.Accepted, "the new root's registry");
            var host = new SpawnDev.Swarm.Pairing.PairingHost(Crypto, s.CoOwner, owner);
            var invite = host.CreateInvite(TimeSpan.FromMinutes(5));
            Expect(invite.RootOwnerPublicKey.AsSpan().SequenceEqual(s.CoOwner.PublicKey), "the invite does not carry the new root");
            var phone = await SwarmKey.GenerateAsync(Crypto);
            var guestCode = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var link = await ConnectAsync();
            var hosting = host.AcceptAsync(link.A, async p => p.ShortCode == await guestCode.Task);
            var joining = SpawnDev.Swarm.Pairing.PairingGuest.JoinAsync(Crypto, invite, phone, "phone", link.B, c => guestCode.TrySetResult(c));
            var (hr, (gr, gv)) = (await hosting, await joining);
            Expect(hr.Succeeded && gr.Succeeded, $"pairing: host {hr.Outcome} ({hr.Detail}), guest {gr.Outcome} ({gr.Detail})");
            Expect(gv!.PinnedRoot.AsSpan().SequenceEqual(s.CoOwner.PublicKey) && gv.Current!.HasRole(phone.PublicKey, SwarmRole.Worker), "the new device did not pin the new root or is not listed");
        }

        /// <summary>
        /// A member restarted after a takeover keeps the new pin: right after it (nothing signed by the new root yet) and after
        /// the new root's first registry. A blob with an unknown format byte is refused (Lore).
        /// </summary>
        [TestMethod]
        public async Task Takeover_TrustState_RestartKeepsPin_UnknownFormatRefused()
        {
            var t = await NewTakeoverHiveAsync();
            await ExpectRotation(t.Device, await RootRotation.CreateTakeoverAsync(t.CoOwner, t.HiveId, t.Root.PublicKey, 1, 1), RegistryDecision.Accepted, "the co-owner takes over");
            var early = await RegistryVerifier.RestoreAsync(Crypto, t.HiveId, t.Device.ExportTrustState());
            Expect(early.PinnedRoot.AsSpan().SequenceEqual(t.CoOwner.PublicKey) && early.Current?.Seq == 1, $"restart right after the takeover: pin moved {early.PinnedRoot.AsSpan().SequenceEqual(t.CoOwner.PublicKey)}, seq {early.Current?.Seq}");
            var r2 = await SwarmRegistry.CreateSignedAsync(t.CoOwner, t.HiveId, 2, Array.Empty<SwarmMember>(), new[] { Owner(t.CoOwner) }, new[] { new SwarmRevocation(t.Root.PublicKey, 2, "lost") });
            await ExpectDecision(early, r2.ToWire(), RegistryDecision.Accepted, "the new root's registry on the restarted member");
            var later = await RegistryVerifier.RestoreAsync(Crypto, t.HiveId, early.ExportTrustState());
            Expect(later.Current?.Seq == 2 && later.RotationChain.Count == 1, $"restart after the new root signed: seq {later.Current?.Seq}, chain {later.RotationChain.Count}");
            var fromOld = await SwarmRegistry.CreateSignedAsync(t.Root, t.HiveId, 3, Array.Empty<SwarmMember>(), new[] { Owner(t.Root) }, NoRevocations);
            await ExpectDecision(later, fromOld.ToWire(), RegistryDecision.SignerRevoked, "the old root after a restart");

            var blob = later.ExportTrustState();
            blob[0] = 99;
            Exception? refused = null;
            try { await RegistryVerifier.RestoreAsync(Crypto, t.HiveId, blob); } catch (CanonicalFormatException ex) { refused = ex; }
            Expect(refused != null, "a trust state with an unknown format byte was accepted");
        }
    }
}
