using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Pairing;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>
    /// Registries signed by a co-owner (Worf, 2026-12-24: a second owner could not let a new device in). A device that does not know
    /// that co-owner yet, because it is being paired or was away when it was added, gets the registries that prove it
    /// (RegistryVerifier.CurrentProof) in pairing, in the handshake and in pushes, and keeps them across a restart.
    /// </summary>
    public abstract partial class SwarmTestBase
    {
        /// <summary>
        /// r1: signed by the root, owners root only. r2: signed by the root, adds the owner B. r3: signed by B, adds the owner C.
        /// r4: signed by C. Members in all of them: the root, B, C and a device D.
        /// </summary>
        private sealed record CoOwnerHive(Swarm S, SwarmKey B, SwarmKey C, SwarmKey D, SwarmRegistry R1, SwarmRegistry R2, SwarmRegistry R3, SwarmRegistry R4)
        {
            public SwarmMember[] Members => new[] { Member(S.Root.PublicKey), Member(B.PublicKey), Member(C.PublicKey), Member(D.PublicKey) };
        }

        private static Task<SwarmRegistry> SignAsync(Swarm s, SwarmKey signer, ulong seq, SwarmMember[] members, SwarmOwner[] owners, SwarmRevocation[]? revoked = null) =>
            SwarmRegistry.CreateSignedAsync(signer, s.HiveId, seq, members, owners, revoked ?? NoRevocations);

        private async Task<CoOwnerHive> NewCoOwnerHiveAsync()
        {
            var s = await NewSwarmAsync();
            var (b, c, d) = (await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto), await SwarmKey.GenerateAsync(Crypto));
            var m = new[] { Member(s.Root.PublicKey), Member(b.PublicKey), Member(c.PublicKey), Member(d.PublicKey) };
            return new CoOwnerHive(s, b, c, d,
                await SignAsync(s, s.Root, 1, m, new[] { Owner(s.Root) }),
                await SignAsync(s, s.Root, 2, m, new[] { Owner(s.Root), Owner(b) }),
                await SignAsync(s, b, 3, m, new[] { Owner(s.Root), Owner(b), Owner(c) }),
                await SignAsync(s, c, 4, m, new[] { Owner(s.Root), Owner(b), Owner(c) }));
        }

        /// <summary>A verifier of this swarm that was there for every one of <paramref name="registries"/>.</summary>
        private async Task<RegistryVerifier> WitnessAsync(Swarm s, params SwarmRegistry[] registries)
        {
            var v = new RegistryVerifier(Crypto, s.HiveId, s.Root.PublicKey);
            foreach (var r in registries) await ExpectDecision(v, r.ToWire(), RegistryDecision.Accepted, $"test setup: registry {r.Seq}");
            return v;
        }

        private static List<byte[]> Proof(RegistryVerifier v) => v.CurrentProof.Select(r => r.ToWire()).ToList();
        private static string Seqs(IEnumerable<SwarmRegistry> registries) => string.Join(",", registries.Select(r => r.Seq));

        /// <summary>
        /// A device that only knows the root refuses a co-owner's registry on its own (nothing vouches for the signer) and accepts it with
        /// its proof, raising Accepted once. The proof is only as long as it must be, and gone once the root signs again.
        /// </summary>
        [TestMethod]
        public async Task CoOwner_Proof_NewDeviceAcceptsIt()
        {
            var h = await NewCoOwnerHiveAsync();
            var owner = await WitnessAsync(h.S, h.R1, h.R2);
            Expect(owner.CurrentProof.Count == 0, $"the root's own registry comes with a proof: {Seqs(owner.CurrentProof)}");
            await ExpectDecision(owner, h.R3.ToWire(), RegistryDecision.Accepted, "r3");
            Expect(Seqs(owner.CurrentProof) == "2", $"the proof of r3 is {Seqs(owner.CurrentProof)}, expected 2");
            await ExpectDecision(owner, h.R4.ToWire(), RegistryDecision.Accepted, "r4");
            Expect(Seqs(owner.CurrentProof) == "2,3", $"the proof of r4 is {Seqs(owner.CurrentProof)}, expected 2,3");

            var fresh = new RegistryVerifier(Crypto, h.S.HiveId, h.S.Root.PublicKey);
            var accepted = new List<ulong>();
            fresh.Accepted += r => accepted.Add(r.Seq);
            await ExpectDecision(fresh, h.R4.ToWire(), RegistryDecision.SignerNotAuthorized, "a co-owner's registry with no proof on a new device");
            var got = await fresh.AcceptAsync(h.R4.ToWire(), Proof(owner));
            Expect(got == RegistryDecision.Accepted && fresh.Current!.Seq == 4, $"with its proof: {got}, holds {fresh.Current?.Seq}");
            Expect(accepted.SequenceEqual(new ulong[] { 4 }), $"Accepted was raised for {string.Join(",", accepted)}, expected once, for 4");
            Expect(Seqs(fresh.CurrentProof) == "2,3", $"the new device can prove it with {Seqs(fresh.CurrentProof)}, expected 2,3");

            // B signs again: B was an owner from r2 on, so r3 and r4 are not needed for it.
            var r5 = await SignAsync(h.S, h.B, 5, h.Members, new[] { Owner(h.S.Root), Owner(h.B), Owner(h.C) });
            await ExpectDecision(fresh, r5.ToWire(), RegistryDecision.Accepted, "r5");
            Expect(Seqs(fresh.CurrentProof) == "2", $"the proof of r5 is {Seqs(fresh.CurrentProof)}, expected 2");
            var r6 = await SignAsync(h.S, h.S.Root, 6, h.Members, new[] { Owner(h.S.Root), Owner(h.B), Owner(h.C) });
            await ExpectDecision(fresh, r6.ToWire(), RegistryDecision.Accepted, "r6");
            Expect(fresh.CurrentProof.Count == 0, $"the root signed, and there is still a proof: {Seqs(fresh.CurrentProof)}");
        }

        /// <summary>
        /// A device that was away catches up from ANY point it stopped at, also inside the time an owner was removed: the proof goes
        /// through the registry that made the signer an owner again, not through the one that first did.
        /// </summary>
        [TestMethod]
        public async Task CoOwner_Proof_CatchesUpFromAnyPoint()
        {
            var h = await NewCoOwnerHiveAsync();
            var with = new[] { Owner(h.S.Root), Owner(h.B), Owner(h.C) };
            var history = new[]
            {
                h.R1, h.R2, h.R3, h.R4,
                await SignAsync(h.S, h.B, 5, h.Members, new[] { Owner(h.S.Root), Owner(h.B) }),    // C is no longer an owner
                await SignAsync(h.S, h.B, 6, h.Members, with),                                   // and is one again
                await SignAsync(h.S, h.C, 7, h.Members, with),                                   // and signs
                await SignAsync(h.S, h.S.Root, 8, h.Members, with),                              // the root signs: the proof starts here
                await SignAsync(h.S, h.B, 9, h.Members, new[] { Owner(h.S.Root), Owner(h.B) }),    // C is no owner in this one only,
                await SignAsync(h.S, h.B, 10, h.Members, with),                                  // and the proof has 8 and 10
            };
            var owner = await WitnessAsync(h.S, history);
            // Also after a restart: the path alone would not show that C was away for a while.
            var restarted = await RegistryVerifier.RestoreAsync(Crypto, h.S.HiveId, owner.ExportTrustState(), h.S.Root.PublicKey);
            var last = await SignAsync(h.S, h.C, 11, h.Members, with);
            foreach (var (v, name) in new[] { (owner, "the owner"), (restarted, "the restarted owner") })
            {
                await ExpectDecision(v, last.ToWire(), RegistryDecision.Accepted, $"the last registry at {name}");
                for (int stopped = 0; stopped <= history.Length; stopped++)
                {
                    var away = await WitnessAsync(h.S, history.Take(stopped).ToArray());
                    var got = await away.AcceptAsync(last.ToWire(), Proof(v));
                    Expect(got == RegistryDecision.Accepted && away.Current!.Seq == 11, $"a device that stopped at {stopped}, with the proof {Seqs(v.CurrentProof)} from {name}: {got}, holds {away.Current?.Seq}");
                }
            }
        }

        /// <summary>
        /// A proof proves nothing that is not so: an owner that was removed or revoked cannot use the registry that once listed it, a stranger's
        /// registry stays refused, a forged step is a bad signature, and an over-long proof is malformed.
        /// </summary>
        [TestMethod]
        public async Task CoOwner_Proof_GivesNoAuthority()
        {
            var h = await NewCoOwnerHiveAsync();
            async Task Refused(RegistryVerifier v, SwarmRegistry registry, SwarmRegistry[] proof, RegistryDecision expected, string why)
            {
                var before = v.Current;
                var got = await v.AcceptAsync(registry.ToWire(), proof.Select(p => p.ToWire()).ToList());
                Expect(got == expected, $"{why}: expected {expected}, got {got}");
                Expect(ReferenceEquals(before, v.Current), $"{why}: the current registry changed");
            }
            var byB = await SignAsync(h.S, h.B, 9, h.Members, new[] { Owner(h.B) });
            var removed = await SignAsync(h.S, h.S.Root, 5, h.Members, new[] { Owner(h.S.Root) });
            await Refused(await WitnessAsync(h.S, h.R1, h.R2, removed), byB, new[] { h.R2 }, RegistryDecision.SignerNotAuthorized, "an owner that was removed");
            var revoked = await SignAsync(h.S, h.S.Root, 5, h.Members, new[] { Owner(h.S.Root), Owner(h.B) }, new[] { new SwarmRevocation(h.B.PublicKey, 5, "lost") });
            await Refused(await WitnessAsync(h.S, h.R1, h.R2, revoked), byB, new[] { h.R2 }, RegistryDecision.SignerRevoked, "an owner that was revoked");

            var stranger = await SwarmKey.GenerateAsync(Crypto);
            var byStranger = await SignAsync(h.S, stranger, 9, h.Members, new[] { Owner(stranger) });
            var listsItself = await SignAsync(h.S, stranger, 8, h.Members, new[] { Owner(stranger) });
            await Refused(await WitnessAsync(h.S, h.R1), byStranger, new[] { listsItself }, RegistryDecision.SignerNotAuthorized, "a stranger vouching for itself");
            var forged = (await SignAsync(h.S, h.S.Root, 8, h.Members, new[] { Owner(h.S.Root), Owner(stranger) })) with { Signature = h.R1.Signature };
            await Refused(await WitnessAsync(h.S, h.R1), byStranger, new[] { forged }, RegistryDecision.BadSignature, "a forged step");
            await Refused(await WitnessAsync(h.S, h.R1), h.R3, Enumerable.Repeat(h.R2, RegistryVerifier.MaxProofLength + 1).ToArray(), RegistryDecision.Malformed, "an over-long proof");
        }

        /// <summary>
        /// A device that restarts keeps a registry a co-owner signed, and what it needs to prove it to others. Before 0.3.17 it fell back to
        /// the last one the ROOT signed and forgot everything after it, a removed device included. A hive with one owner keeps the format an
        /// older version reads.
        /// </summary>
        [TestMethod]
        public async Task CoOwner_TrustState_RestartKeepsRegistryAndProof()
        {
            var h = await NewCoOwnerHiveAsync();
            async Task<RegistryVerifier> Restart(RegistryVerifier v, byte format, string what)
            {
                var blob = v.ExportTrustState();
                Expect(blob[0] == format, $"{what}: format {blob[0]}, expected {format}");
                var restored = await RegistryVerifier.RestoreAsync(Crypto, h.S.HiveId, blob, h.S.Root.PublicKey);
                Expect(restored.Current!.Seq == v.Current!.Seq, $"{what}: the restart went back from registry {v.Current.Seq} to {restored.Current.Seq}");
                Expect(Seqs(restored.CurrentProof) == Seqs(v.CurrentProof), $"{what}: the proof was {Seqs(v.CurrentProof)}, after the restart {Seqs(restored.CurrentProof)}");
                return restored;
            }
            await Restart(await WitnessAsync(h.S, h.R1), RegistryVerifier.TrustStateFormat, "one owner");
            await Restart(await WitnessAsync(h.S, h.R1, h.R2), RegistryVerifier.TrustStateFormatWithProof, "signed by the root");
            await Restart(await WitnessAsync(h.S, h.R1, h.R2, h.R3), RegistryVerifier.TrustStateFormatWithProof, "signed by an owner the root added");
            var v = await Restart(await WitnessAsync(h.S, h.R1, h.R2, h.R3, h.R4), RegistryVerifier.TrustStateFormatWithProof, "signed by an owner an owner added");
            var r5 = await SignAsync(h.S, h.C, 5, h.Members, new[] { Owner(h.S.Root), Owner(h.C) }, new[] { new SwarmRevocation(h.D.PublicKey, 5, "lost") });
            await ExpectDecision(v, r5.ToWire(), RegistryDecision.Accepted, "r5 revokes a device");
            v = await Restart(v, RegistryVerifier.TrustStateFormatWithProof, "r5");
            Expect(v.Current!.IsRevoked(h.D.PublicKey), "the restarted device forgot the revocation");
            var fresh = new RegistryVerifier(Crypto, h.S.HiveId, h.S.Root.PublicKey);
            Expect(await fresh.AcceptAsync(v.Current.ToWire(), Proof(v)) == RegistryDecision.Accepted, "the restarted device cannot prove its registry");

            var damaged = v.ExportTrustState();
            damaged[damaged.Length / 2] ^= 1;
            Exception? refused = null;
            try { await RegistryVerifier.RestoreAsync(Crypto, h.S.HiveId, damaged, h.S.Root.PublicKey); } catch (CanonicalFormatException ex) { refused = ex; }
            Expect(refused != null, "a damaged trust state was restored");
        }

        /// <summary>
        /// Right after a takeover nothing is signed by the new root, so another co-owner cannot prove anything to a device that pins the
        /// new root: it is told so when it makes the invite. Members still take its registries, also after a restart. Once the new root
        /// has signed, the co-owner can invite.
        /// </summary>
        [TestMethod]
        public async Task CoOwner_AfterTakeover_InvitesOnceTheNewRootSigned()
        {
            var h = await NewCoOwnerHiveAsync();
            var v = await WitnessAsync(h.S, h.R1, h.R2, h.R3);
            var host = new PairingHost(Crypto, h.B, v);
            Expect(v.CanIntroduceDevices(h.B.PublicKey) && v.CanIntroduceDevices(h.S.Root.PublicKey), "B and the root cannot invite before the takeover");
            Expect(!v.CanIntroduceDevices(h.D.PublicKey), "a device that is no owner can invite");
            Expect(v.WhyNotIntroduce(h.B.PublicKey) == null, $"B can invite and is told why not: {v.WhyNotIntroduce(h.B.PublicKey)}");
            Expect(v.WhyNotIntroduce(h.D.PublicKey)?.Contains("not an owner") == true, $"a device that is no owner is told: {v.WhyNotIntroduce(h.D.PublicKey)}");
            host.CreateInvite(TimeSpan.FromMinutes(5));
            await ExpectRotation(v, await RootRotation.CreateTakeoverAsync(h.C, h.S.HiveId, h.S.Root.PublicKey, 1, 3), RegistryDecision.Accepted, "C takes over");
            Expect(v.CanIntroduceDevices(h.C.PublicKey), "the new root cannot invite");
            Expect(!v.CanIntroduceDevices(h.B.PublicKey) && !v.CanIntroduceDevices(h.S.Root.PublicKey), "B, or the old root, can invite before the new root signed");
            Expect(v.WhyNotIntroduce(h.S.Root.PublicKey)?.Contains("another owner took over") == true, $"the old root is told: {v.WhyNotIntroduce(h.S.Root.PublicKey)}");
            Exception? refused = null;
            try { host.CreateInvite(TimeSpan.FromMinutes(5)); } catch (InvalidOperationException ex) { refused = ex; }
            Expect(refused != null, "B made an invite no device can use");

            var r4 = await SignAsync(h.S, h.B, 4, h.Members, new[] { Owner(h.B), Owner(h.C) });
            await ExpectDecision(v, r4.ToWire(), RegistryDecision.Accepted, "B signs before the new root does");
            v = await RegistryVerifier.RestoreAsync(Crypto, h.S.HiveId, v.ExportTrustState(), h.S.Root.PublicKey);
            Expect(v.Current?.Seq == 4 && Seqs(v.CurrentProof) == "3", $"after a restart: registry {v.Current?.Seq}, proof {Seqs(v.CurrentProof)}; expected 4 and 3");
            Expect(!v.CanIntroduceDevices(h.B.PublicKey), "B can invite after a restart, before the new root signed");
            Expect(v.WhyNotIntroduce(h.B.PublicKey)?.Contains("root has changed") == true, $"B is told: {v.WhyNotIntroduce(h.B.PublicKey)}");
            Expect(await new RegistryVerifier(Crypto, h.S.HiveId, h.C.PublicKey).AcceptAsync(r4.ToWire(), Proof(v)) == RegistryDecision.SignerNotAuthorized, "a device that pins the new root took B's registry with nothing from that root");
            var r5 = await SignAsync(h.S, h.C, 5, h.Members, new[] { Owner(h.B), Owner(h.C) });
            await ExpectDecision(v, r5.ToWire(), RegistryDecision.Accepted, "the new root signs");
            Expect(v.CanIntroduceDevices(h.B.PublicKey), "B cannot invite after the new root signed");
            var r6 = await SignAsync(h.S, h.B, 6, h.Members, new[] { Owner(h.B), Owner(h.C) });
            await ExpectDecision(v, r6.ToWire(), RegistryDecision.Accepted, "B signs");
            var fresh = new RegistryVerifier(Crypto, h.S.HiveId, h.C.PublicKey);   // the invite pins the new root
            Expect(await fresh.AcceptAsync(r6.ToWire(), Proof(v)) == RegistryDecision.Accepted, "a device that pins the new root refused B's registry");
        }

        /// <summary>The proof is bounded when owners keep making owners without the root: members near the end still catch up, and the root's next signature resets it.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task CoOwner_Proof_Bounded()
        {
            var s = await NewSwarmAsync();
            var v = new RegistryVerifier(Crypto, s.HiveId, s.Root.PublicKey);
            var behind = new RegistryVerifier(Crypto, s.HiveId, s.Root.PublicKey);
            var signer = s.Root;
            const int total = RegistryVerifier.MaxProofLength + 5;
            for (int i = 1; i <= total; i++)
            {
                var next = await SwarmKey.GenerateAsync(Crypto);
                var r = await SignAsync(s, signer, (ulong)i, Array.Empty<SwarmMember>(), new[] { Owner(s.Root), Owner(next) });
                await ExpectDecision(v, r.ToWire(), RegistryDecision.Accepted, $"generation {i}");
                if (i <= total - RegistryVerifier.MaxProofLength) await behind.AcceptAsync(r.ToWire());
                signer = next;
            }
            Expect(v.CurrentProof.Count == RegistryVerifier.MaxProofLength, $"the proof holds {v.CurrentProof.Count}, expected {RegistryVerifier.MaxProofLength}");
            Expect(!v.CanIntroduceDevices(signer.PublicKey), "an owner whose proof no longer reaches the root can invite");
            Expect(await behind.AcceptAsync(v.Current!.ToWire(), Proof(v)) == RegistryDecision.Accepted, "a member that is behind by the longest proof did not catch up");
            var restored = await RegistryVerifier.RestoreAsync(Crypto, s.HiveId, (await WitnessBoundedAsync(s, v)).ExportTrustState(), s.Root.PublicKey);
            Expect(restored.CurrentProof.Count == 0 && restored.CanIntroduceDevices(s.Root.PublicKey), "the root's signature did not reset the proof");
        }

        private async Task<RegistryVerifier> WitnessBoundedAsync(Swarm s, RegistryVerifier v)
        {
            var r = await SignAsync(s, s.Root, v.Current!.Seq + 1, Array.Empty<SwarmMember>(), new[] { Owner(s.Root) });
            await ExpectDecision(v, r.ToWire(), RegistryDecision.Accepted, "the root signs");
            return v;
        }

        /// <summary>
        /// Worf's case over real RTC: the root makes B a co-owner by pairing, B lets C in, C is enrolled, pins the ROOT, restarts, and
        /// connects to both B and the root's device (which was not there when B signed).
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task CoOwner_Pairing_SecondOwnerLetsADeviceIn()
        {
            var o = await NewOwnerAsync();
            async Task<(SwarmKey Key, RegistryVerifier Verifier)> PairAsync(PairingHost host, string label, bool coOwner)
            {
                var key = await SwarmKey.GenerateAsync(Crypto);
                var code = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
                var invite = PairingInvite.FromBytes(host.CreateInvite(TimeSpan.FromMinutes(5), role: SwarmRole.Coordinator, coOwner: coOwner).ToBytes());
                using var link = await ConnectAsync();
                var accept = host.AcceptAsync(link.A, async p => p.ShortCode == await code.Task);
                var join = PairingGuest.JoinAsync(Crypto, invite, key, label, link.B, c => code.TrySetResult(c));
                var (hr, (gr, gv)) = (await accept, await join);
                Expect(hr.Succeeded && gr.Succeeded, $"pairing {label}: host {hr.Outcome} ({hr.Detail}), guest {gr.Outcome} ({gr.Detail})");
                return (key, gv!);
            }
            async Task Connect(SwarmKey a, RegistryVerifier va, SwarmKey b, RegistryVerifier vb, string who)
            {
                using var link = await ConnectAsync();
                var ra = new SwarmHandshake(Crypto, a, va).RunAsync(link.A);
                var rb = new SwarmHandshake(Crypto, b, vb).RunAsync(link.B);
                var (resA, resB) = (await ra, await rb);
                Expect(resA.Succeeded && resB.Succeeded, $"{who}: {resA.Failure} ({resA.Detail}), {resB.Failure} ({resB.Detail})");
            }
            var (b, vb) = await PairAsync(o.Host, "laptop", coOwner: true);
            var (c, vc) = await PairAsync(new PairingHost(Crypto, b, vb), "tablet", coOwner: false);
            Expect(vc.PinnedRoot.AsSpan().SequenceEqual(o.Swarm.Root.PublicKey), "the tablet did not pin the hive's root");
            Expect(vc.Current!.Signer.AsSpan().SequenceEqual(b.PublicKey) && vc.Current.HasRole(c.PublicKey, SwarmRole.Coordinator), "the tablet does not hold the laptop's registry");
            vc = await RegistryVerifier.RestoreAsync(Crypto, o.Swarm.HiveId, vc.ExportTrustState(), o.Swarm.Root.PublicKey);
            Expect(vc.Current?.Seq == 3, $"the restarted tablet holds registry {vc.Current?.Seq}, expected 3");
            await Connect(c, vc, b, vb, "tablet and laptop");
            await Connect(c, vc, o.Swarm.Root, o.Verifier, "tablet and the root's device");
            Expect(o.Verifier.Current!.Seq == 3, $"the root's device holds registry {o.Verifier.Current.Seq}, expected 3");
        }

        /// <summary>
        /// A member that was away while an owner was added, and then that owner signed, catches up in one handshake with any member (it was
        /// refused, SignerNotAuthorized, until the root signed again). With an older peer (handshake 4) an ordinary newer registry
        /// still goes across, both ways.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task CoOwner_Handshake_MemberThatWasAwayCatchesUp()
        {
            var h = await NewCoOwnerHiveAsync();
            async Task<(SwarmHandshakeResult Away, SwarmHandshakeResult Peer)> Meet(RegistryVerifier away, RegistryVerifier peer, ushort awaySpeaks = SwarmHello.CurrentVersion, ushort peerSpeaks = SwarmHello.CurrentVersion)
            {
                using var link = await ConnectAsync();
                var ra = new SwarmHandshake(Crypto, h.D, away) { AnnouncedVersion = awaySpeaks }.RunAsync(link.A);
                var rb = new SwarmHandshake(Crypto, h.C, peer) { AnnouncedVersion = peerSpeaks }.RunAsync(link.B);
                return (await ra, await rb);
            }
            var peer = await WitnessAsync(h.S, h.R1, h.R2, h.R3, h.R4);
            var away = await WitnessAsync(h.S, h.R1);
            var (a, p) = await Meet(away, peer);
            Expect(a.Succeeded && p.Succeeded, $"the member that was away: {a.Failure} ({a.Detail}); its peer: {p.Failure} ({p.Detail})");
            Expect(away.Current!.Seq == 4, $"the member that was away holds registry {away.Current.Seq}, expected 4");

            foreach (var (awaySpeaks, peerSpeaks) in new[] { ((ushort)4, SwarmHello.CurrentVersion), (SwarmHello.CurrentVersion, (ushort)4) })
            {
                away = await WitnessAsync(h.S, h.R1);
                (a, p) = await Meet(away, await WitnessAsync(h.S, h.R1, h.R2), awaySpeaks, peerSpeaks);
                Expect(a.Succeeded && p.Succeeded && away.Current!.Seq == 2, $"handshake {awaySpeaks} with {peerSpeaks}: {a.Failure} ({a.Detail}), {p.Failure} ({p.Detail}), registry {away.Current!.Seq}");
            }
        }

        /// <summary>
        /// A takeover whose authorising registry was signed by a co-owner the member never heard of: r2 (root) adds B, r3 (B) adds C, C takes over
        /// citing r3 and signs r4. A member that stopped at r1 follows all of it in one handshake.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task CoOwner_Handshake_TakeoverByAnOwnerAnOwnerAdded()
        {
            var h = await NewCoOwnerHiveAsync();
            var peer = await WitnessAsync(h.S, h.R1, h.R2, h.R3);
            await ExpectRotation(peer, await RootRotation.CreateTakeoverAsync(h.C, h.S.HiveId, h.S.Root.PublicKey, 1, 3), RegistryDecision.Accepted, "C takes over");
            await ExpectDecision(peer, h.R4.ToWire(), RegistryDecision.Accepted, "C signs as the root");
            peer = await RegistryVerifier.RestoreAsync(Crypto, h.S.HiveId, peer.ExportTrustState(), h.S.Root.PublicKey); // what proves r3 survives a restart too
            var away = await WitnessAsync(h.S, h.R1);
            using var link = await ConnectAsync();
            var ra = new SwarmHandshake(Crypto, h.D, away).RunAsync(link.A);
            var rb = new SwarmHandshake(Crypto, h.C, peer).RunAsync(link.B);
            var (a, p) = (await ra, await rb);
            Expect(a.Succeeded && p.Succeeded, $"the member that was away: {a.Failure} ({a.Detail}); its peer: {p.Failure} ({p.Detail})");
            Expect(away.PinnedRoot.AsSpan().SequenceEqual(h.C.PublicKey) && away.Current!.Seq == 4, $"followed the takeover {away.PinnedRoot.AsSpan().SequenceEqual(h.C.PublicKey)}, registry {away.Current!.Seq}");
        }

        // ------------------------------------------------------------------ two owners sign while apart

        /// <summary>Everything RegistryForked says on <paramref name="v"/>, as "dropped by who (seq) for seq".</summary>
        private static List<RegistryFork> Forks(RegistryVerifier v)
        {
            var forks = new List<RegistryFork>();
            v.RegistryForked += forks.Add;
            return forks;
        }

        private static bool Same(SwarmRegistry? a, SwarmRegistry? b) => a != null && b != null && a.ToWire().AsSpan().SequenceEqual(b.ToWire());

        /// <summary>
        /// Two owners sign the same number (Worf, 2026-12-24: each side refused the other's as not newer, and the hive stayed split). Whichever
        /// a device sees first, all end on the same one, and each device says once which one was dropped. An owner that was removed cannot
        /// undo that by signing the same number.
        /// </summary>
        [TestMethod]
        public async Task Fork_SameNumber_EveryDeviceKeepsTheSame()
        {
            var h = await NewCoOwnerHiveAsync();
            var all = new[] { Owner(h.S.Root), Owner(h.B), Owner(h.C) };
            Task<SwarmRegistry> Sign(SwarmKey signer, ulong seq, params SwarmOwner[] owners) => SignAsync(h.S, signer, seq, h.Members, owners);
            async Task Check(SwarmRegistry stands, SwarmRegistry dropped, string why)
            {
                foreach (var order in new[] { new[] { stands, dropped }, new[] { dropped, stands } })
                {
                    var v = await WitnessAsync(h.S, h.R1, h.R2, h.R3);
                    var forks = Forks(v);
                    foreach (var r in order.Concat(order)) await v.AcceptAsync(r.ToWire());
                    Expect(Same(v.Current, stands), $"{why}: a device that saw {(order[0] == stands ? "the right one" : "the other one")} first keeps the wrong one");
                    // A device that already holds the one that takes the signer's rights away has no business with what that signer sends.
                    if (order[0] == stands && !stands.IsActiveOwner(dropped.Signer)) Expect(forks.Count == 0, $"{why}: RegistryForked was raised for a removed owner's registry");
                    else Expect(forks.Count == 1 && Same(forks[0].Dropped, dropped) && Same(forks[0].Kept, stands), $"{why}: RegistryForked was raised {forks.Count} times, expected once, naming the dropped one");
                    // Handed in without a history: where the two parted is not known, and must not be guessed.
                    if (forks.Count == 1) Expect(forks[0].LastCommonSeq == null && forks[0].WasCurrent == (order[0] == dropped), $"{why}: last common {forks[0].LastCommonSeq?.ToString() ?? "unknown"}, was current {forks[0].WasCurrent}");
                }
            }
            var (first, second) = h.B.PublicKey.AsSpan().SequenceCompareTo(h.C.PublicKey) < 0 ? (h.B, h.C) : (h.C, h.B);
            await Check(await Sign(first, 4, all), await Sign(second, 4, all), "two co-owners");
            await Check(await Sign(h.S.Root, 4, all), await Sign(first, 4, all), "the root and a co-owner");
            await Check(await Sign(second, 4, Owner(h.S.Root), Owner(second)), await Sign(first, 4, all), "a co-owner that removes the other");
            // Each removes the other: nothing to choose by. Both stay where they are, and the root settles it.
            var (b4, c4) = (await Sign(h.B, 4, Owner(h.S.Root), Owner(h.B)), await Sign(h.C, 4, Owner(h.S.Root), Owner(h.C)));
            var (vb, vc) = (await WitnessAsync(h.S, h.R1, h.R2, h.R3, b4), await WitnessAsync(h.S, h.R1, h.R2, h.R3, c4));
            await ExpectDecision(vb, c4.ToWire(), RegistryDecision.NotNewer, "each removes the other, seen from B");
            await ExpectDecision(vc, b4.ToWire(), RegistryDecision.NotNewer, "each removes the other, seen from C");
            var r5 = await Sign(h.S.Root, 5, all);
            await ExpectDecision(vb, r5.ToWire(), RegistryDecision.Accepted, "the root settles it for B");
            await ExpectDecision(vc, r5.ToWire(), RegistryDecision.Accepted, "the root settles it for C");
            // Three that each remove the next: no order fits, and still no device goes round in circles.
            var owners4 = new[] { Owner(h.S.Root), Owner(h.B), Owner(h.C), Owner(h.D) };
            var r4 = await Sign(h.C, 4, owners4);
            var ring = new[] { await Sign(h.B, 5, Owner(h.S.Root), Owner(h.B), Owner(h.D)), await Sign(h.C, 5, Owner(h.S.Root), Owner(h.C), Owner(h.B)), await Sign(h.D, 5, Owner(h.S.Root), Owner(h.D), Owner(h.C)) };
            var vr = await WitnessAsync(h.S, h.R1, h.R2, h.R3, r4, ring[0]);
            var changes = 0;
            vr.Accepted += _ => changes++;
            for (int i = 0; i < 5; i++) foreach (var r in ring) await vr.AcceptAsync(r.ToWire());
            Expect(changes <= 2, $"a device changed its registry {changes} times between three with the same number");
        }

        /// <summary>
        /// B and C sign while they cannot reach each other. When they meet, both hold the same registry after ONE handshake and connect. When one of them
        /// had signed more, its line stands, and the other learns that its own change was dropped, also when it hears of it
        /// from a member in between, and after restarts.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Fork_OwnersMeetAgain_SameRegistryAndTold()
        {
            var h = await NewCoOwnerHiveAsync();
            var all = new[] { Owner(h.S.Root), Owner(h.B), Owner(h.C) };
            async Task Meet(SwarmKey a, RegistryVerifier va, SwarmKey b, RegistryVerifier vb, string who)
            {
                using var link = await ConnectAsync();
                var ra = new SwarmHandshake(Crypto, a, va).RunAsync(link.A);
                var rb = new SwarmHandshake(Crypto, b, vb).RunAsync(link.B);
                var (resA, resB) = (await ra, await rb);
                Expect(resA.Succeeded && resB.Succeeded, $"{who}: {resA.Failure} ({resA.Detail}), {resB.Failure} ({resB.Detail})");
                Expect(Same(va.Current, vb.Current), $"{who}: the two hold different registries after the handshake");
            }
            var phone = Member((await SwarmKey.GenerateAsync(Crypto)).PublicKey);
            var tablet = Member((await SwarmKey.GenerateAsync(Crypto)).PublicKey);
            var b4 = await SignAsync(h.S, h.B, 4, h.Members.Append(phone).ToArray(), all);
            var c4 = await SignAsync(h.S, h.C, 4, h.Members.Append(tablet).ToArray(), all);
            var (vb, vc) = (await WitnessAsync(h.S, h.R1, h.R2, h.R3, b4), await WitnessAsync(h.S, h.R1, h.R2, h.R3, c4));
            var (fb, fc) = (Forks(vb), Forks(vc));
            await Meet(h.B, vb, h.C, vc, "one change each");
            var lost = Same(vb.Current, b4) ? c4 : b4;
            foreach (var (forks, name) in new[] { (fb, "B"), (fc, "C") })
                Expect(forks.Count == 1 && Same(forks[0].Dropped, lost) && Same(forks[0].Kept, vb.Current), $"one change each: {name} was told {forks.Count} times, expected once, naming the dropped one");
            Expect(fb[0].LastCommonSeq == 3 && fc[0].LastCommonSeq == 3, $"one change each: both had 3, B was told {fb[0].LastCommonSeq?.ToString() ?? "unknown"} and C {fc[0].LastCommonSeq?.ToString() ?? "unknown"}");
            Expect(fb[0].WasCurrent == Same(lost, b4) && fc[0].WasCurrent == Same(lost, c4), $"one change each: only the device that held the dropped one lost its own change (B {fb[0].WasCurrent}, C {fc[0].WasCurrent})");

            // B signed twice, C once. C learns it from B, or from the root's device, which was with B all along; everybody restarted.
            var b5 = await SignAsync(h.S, h.B, 5, h.Members.Append(phone).ToArray(), all);
            foreach (var fromB in new[] { true, false })
            {
                async Task<RegistryVerifier> Restarted(params SwarmRegistry[] held) =>
                    await RegistryVerifier.RestoreAsync(Crypto, h.S.HiveId, (await WitnessAsync(h.S, held)).ExportTrustState(), h.S.Root.PublicKey);
                var who = fromB ? "C and B" : "C and the root's device";
                var other = await Restarted(h.R1, h.R2, h.R3, b4, b5);
                if (!fromB)
                {
                    var rootDevice = await WitnessAsync(h.S, h.R1, h.R2, h.R3);
                    await Meet(h.S.Root, rootDevice, h.B, other, "the root's device and B");
                    other = rootDevice;
                }
                vc = await Restarted(h.R1, h.R2, h.R3, c4);
                fc = Forks(vc);
                var fo = Forks(other);
                await Meet(h.C, vc, fromB ? h.B : h.S.Root, other, who);
                Expect(Same(vc.Current, b5), $"{who}: C does not hold B's newer registry");
                Expect(fc.Count == 1 && Same(fc[0].Dropped, c4) && Same(fc[0].Kept, b5), $"{who}: C was told {fc.Count} times that its change was dropped, expected once");
                Expect(fc[0].LastCommonSeq == 3 && fc[0].WasCurrent, $"{who}: C was told that the last common one was {fc[0].LastCommonSeq?.ToString() ?? "unknown"} (was current: {fc[0].WasCurrent}), expected 3");
                Expect(fo.Count == 0, $"{who}: the other side was told of a dropped change, and its own stands");
            }
            // C's change is not the newest of the dropped line: the root signed on top of it. C must still learn that its own is gone.
            vc = await WitnessAsync(h.S, h.R1, h.R2, h.R3, c4, await SignAsync(h.S, h.S.Root, 5, h.Members.Append(tablet).ToArray(), all));
            fc = Forks(vc);
            var b6 = await SignAsync(h.S, h.B, 6, h.Members.Append(phone).ToArray(), all);
            await Meet(h.C, vc, h.B, await WitnessAsync(h.S, h.R1, h.R2, h.R3, b4, b5, b6), "C, with the root's change on top of its own, and B");
            Expect(fc.Count == 1 && fc[0].Dropped.Seq == 5 && fc[0].WasCurrent && fc[0].LastCommonSeq == 3, $"C, under the root's change: told {fc.Count} times, last common {fc.FirstOrDefault()?.LastCommonSeq?.ToString() ?? "unknown"}, expected once and 3");
            // A device that does not know what came between 3 and 6 on its own line cannot say where the lines parted, and says so.
            var (r6, r7) = (await SignAsync(h.S, h.S.Root, 6, h.Members, all), await SignAsync(h.S, h.S.Root, 7, h.Members, all));
            var gap = await WitnessAsync(h.S, h.R1, h.R2, h.R3);
            await Meet(h.D, gap, h.S.Root, await WitnessAsync(h.S, h.R1, r6, r7), "a member at 3 and one that knows only 6 and 7");
            var fgap = Forks(gap);
            var (b7, b8) = (await SignAsync(h.S, h.B, 7, h.Members, all), await SignAsync(h.S, h.B, 8, h.Members, all));
            await Meet(h.D, gap, h.B, await WitnessAsync(h.S, h.R1, h.R2, h.R3, b4, b5, b6, b7, b8), "the member with the gap and B");
            Expect(fgap.Count == 1 && fgap[0].WasCurrent && fgap[0].LastCommonSeq == null, $"the member with the gap: told {fgap.Count} times, last common {fgap.FirstOrDefault()?.LastCommonSeq?.ToString() ?? "unknown"}, expected once and unknown");
            // Nothing was dropped when a device just fell behind.
            var behind = await WitnessAsync(h.S, h.R1, h.R2);
            var fbehind = Forks(behind);
            await Meet(h.D, behind, h.B, await WitnessAsync(h.S, h.R1, h.R2, h.R3, b4, b5), "a member that was away and B");
            Expect(fbehind.Count == 0, "a member that was only behind was told of a dropped change");
        }

        /// <summary>Two connected owners sign at the same moment: the pushes cross, and both end on the same registry with the session open.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Fork_ConnectedOwnersSignAtOnce_PushSettlesIt()
        {
            var h = await NewCoOwnerHiveAsync();
            var all = new[] { Owner(h.S.Root), Owner(h.B), Owner(h.C) };
            var (vb, vc) = (await WitnessAsync(h.S, h.R1, h.R2, h.R3), await WitnessAsync(h.S, h.R1, h.R2, h.R3));
            using var link = await SwarmLink.ConnectAsync(Crypto, h.B, vb, h.C, vc);
            using var syncB = new SwarmRegistrySync(vb, h.B.PublicKey);
            using var syncC = new SwarmRegistrySync(vc, h.C.PublicKey);
            Expect(syncB.Attach(link.A) && syncC.Attach(link.B), "a session was not attached");
            link.A.Start(); link.B.Start();
            var (b4, c4) = (await SignAsync(h.S, h.B, 4, h.Members, all), await SignAsync(h.S, h.C, 4, h.Members, all));
            var forks = Forks(vb);
            await Task.WhenAll(vb.AcceptAsync(b4.ToWire()), vc.AcceptAsync(c4.ToWire()));
            await WaitForAsync(() => Same(vb.Current, vc.Current) && forks.Count == 1, 10000, "both owners to hold the same registry, and B to be told which was dropped");
            Expect(!link.A.Closed.IsCompleted && !link.B.Closed.IsCompleted, "a session closed");
        }

        /// <summary>
        /// The push over an open session: A takes r2..r4 in one step (as from a handshake with someone else) and pushes only the newest, so B, still
        /// at r1, needs the proof with it. Once with the registry sync on both sides, once answered by relayers alone.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task CoOwner_Push_CarriesTheProof()
        {
            var h = await NewCoOwnerHiveAsync();
            var owner = await WitnessAsync(h.S, h.R1, h.R2, h.R3, h.R4);
            static SwarmSession Make(SwarmLinkEnd e) => new(e.PeerDevicePublicKey, e.Verifier, e.Control, e.Bulk) { PeerVersion = e.PeerVersion };
            foreach (var relayers in new[] { false, true })
            {
                var what = relayers ? "relayers" : "registry sync";
                var (va, vb) = (await WitnessAsync(h.S, h.R1), await WitnessAsync(h.S, h.R1));
                using var link = await SwarmLink.ConnectAsync(Crypto, h.C, va, h.D, vb, Make);
                using var syncA = new SwarmRegistrySync(va, h.C.PublicKey);
                using var syncB = new SwarmRegistrySync(vb, h.D.PublicKey);
                if (relayers)
                {
                    new Relay.SwarmRelayer(Crypto, h.C, va).Attach(link.A);
                    new Relay.SwarmRelayer(Crypto, h.D, vb).Attach(link.B);
                }
                else Expect(syncA.Attach(link.A) && syncB.Attach(link.B), "a session was not attached");
                link.A.Start(); link.B.Start();
                Expect(await va.AcceptAsync(h.R4.ToWire(), Proof(owner)) == RegistryDecision.Accepted, "A refused r4");
                // A relayer pushes only when asked: B offers what it holds.
                if (relayers) await link.B.SendServiceAsync(SwarmServiceTypes.RegistrySync, new CanonicalWriter().U8(1).U64(1).ToArray(), SwarmChannelKind.Control);
                await WaitForAsync(() => vb.Current?.Seq == 4, 10000, $"B to hold r4 ({what})");
                Expect(!link.A.Closed.IsCompleted && !link.B.Closed.IsCompleted, $"a session closed ({what})");
            }
        }
    }
}
