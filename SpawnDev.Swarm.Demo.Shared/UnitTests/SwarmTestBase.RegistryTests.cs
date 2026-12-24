using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    public abstract partial class SwarmTestBase
    {
        private sealed record Hive(SwarmKey Root, byte[] HiveId, RegistryVerifier Device);

        private async Task<Hive> NewHiveAsync()
        {
            var root = await SwarmKey.GenerateAsync(Crypto);
            var hiveId = await SwarmKey.HiveIdAsync(Crypto, root.PublicKey);
            return new Hive(root, hiveId, new RegistryVerifier(Crypto, hiveId, root.PublicKey));
        }

        private static SwarmOwner Owner(SwarmKey k) => new(k.PublicKey, "owner", 1);
        private static SwarmMember Member(byte[] pub, SwarmRole role = SwarmRole.Worker) => new(pub, role, 10, "device", 1);
        private static readonly SwarmRevocation[] NoRevocations = Array.Empty<SwarmRevocation>();

        private async Task ExpectDecision(RegistryVerifier v, byte[] wire, RegistryDecision expected, string why)
        {
            var before = v.Current;
            var got = await v.AcceptAsync(wire);
            Expect(got == expected, $"{why}: expected {expected}, got {got}");
            if (expected != RegistryDecision.Accepted) Expect(ReferenceEquals(before, v.Current), $"{why}: a rejected registry replaced the current one");
            else Expect(v.Current != null && v.Current.ToWire().AsSpan().SequenceEqual(wire), $"{why}: an accepted registry was not adopted");
        }

        /// <summary>A key signs canonical bytes; a public-only copy rebuilt from the raw 32 bytes verifies them, and rejects tampered data or a wrong-length signature.</summary>
        [TestMethod]
        public async Task Keys_SignVerify_FromRawPublicKey()
        {
            var key = await SwarmKey.GenerateAsync(Crypto);
            Expect(key.PublicKey.Length == 32, $"public key is {key.PublicKey.Length} bytes, expected 32");
            var data = new byte[] { 1, 2, 3, 4 };
            var sig = await key.SignAsync(data);
            Expect(sig.Length == 64, $"signature is {sig.Length} bytes, expected 64");
            var pub = await SwarmKey.FromPublicKeyAsync(Crypto, key.PublicKey);
            Expect(!pub.CanSign, "a public-only key claims it can sign");
            Expect(await pub.VerifyAsync(data, sig), "a valid signature did not verify");
            Expect(!await pub.VerifyAsync(new byte[] { 1, 2, 3, 5 }, sig), "a signature verified over tampered data");
            Expect(!await pub.VerifyAsync(data, sig[..63]), "a 63-byte signature verified");
        }

        /// <summary>The hive id is deterministic for a root key and differs between root keys.</summary>
        [TestMethod]
        public async Task Keys_HiveId_DeterministicPerRoot()
        {
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var a1 = await SwarmKey.HiveIdAsync(Crypto, a.PublicKey);
            var a2 = await SwarmKey.HiveIdAsync(Crypto, a.PublicKey);
            var b1 = await SwarmKey.HiveIdAsync(Crypto, b.PublicKey);
            Expect(a1.Length == 32, "hive id is not 32 bytes");
            Expect(a1.AsSpan().SequenceEqual(a2), "hive id is not deterministic");
            Expect(!a1.AsSpan().SequenceEqual(b1), "two roots gave the same hive id");
        }

        /// <summary>With no current registry, the first registry signed by the pinned root is accepted.</summary>
        [TestMethod]
        public async Task Registry_Accepts_FirstFromPinnedRoot()
        {
            var h = await NewHiveAsync();
            var reg = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, new[] { Member(new byte[32]) }, new[] { Owner(h.Root) }, NoRevocations);
            await ExpectDecision(h.Device, reg.ToWire(), RegistryDecision.Accepted, "first registry from the root");
        }

        /// <summary>One flipped signature byte, or one changed field after signing, is rejected.</summary>
        [TestMethod]
        public async Task Registry_Rejects_BadSignature()
        {
            var h = await NewHiveAsync();
            var reg = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, new[] { Member(new byte[32]) }, new[] { Owner(h.Root) }, NoRevocations);
            var badSig = (byte[])reg.Signature.Clone(); badSig[0] ^= 0x01;
            await ExpectDecision(h.Device, (reg with { Signature = badSig }).ToWire(), RegistryDecision.BadSignature, "flipped signature byte");
            var promoted = reg with { Members = new[] { Member(new byte[32], SwarmRole.Owner) } };
            await ExpectDecision(h.Device, promoted.ToWire(), RegistryDecision.BadSignature, "role changed after signing");
        }

        /// <summary>
        /// RegistryVerifier.Accepted (0.2.11): raised once for each adopted registry, with that registry, and never for a refused one (equal or
        /// older sequence, bad signature). A throwing listener does not fail the accept.
        /// </summary>
        [TestMethod]
        public async Task Registry_AcceptedEvent_OncePerAdoptedRegistry()
        {
            var h = await NewHiveAsync();
            var seen = new List<ulong>();
            h.Device.Accepted += r => seen.Add(r.Seq);
            h.Device.Accepted += _ => throw new InvalidOperationException("a listener that throws");
            var r1 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(h.Root) }, NoRevocations);
            var r2 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 2, new[] { Member(new byte[32]) }, new[] { Owner(h.Root) }, NoRevocations);
            await ExpectDecision(h.Device, r1.ToWire(), RegistryDecision.Accepted, "seq 1");
            await ExpectDecision(h.Device, r1.ToWire(), RegistryDecision.NotNewer, "seq 1 again");
            var bad = (byte[])r2.Signature.Clone(); bad[0] ^= 1;
            await ExpectDecision(h.Device, (r2 with { Signature = bad }).ToWire(), RegistryDecision.BadSignature, "seq 2, bad signature");
            await ExpectDecision(h.Device, r2.ToWire(), RegistryDecision.Accepted, "seq 2");
            Expect(seen.SequenceEqual(new ulong[] { 1, 2 }), $"Accepted fired for [{string.Join(",", seen)}], expected [1,2]");
        }

        /// <summary>
        /// The path Lore's members use: a device holding registry 1 connects to one holding registry 2, and the handshake hands it the newer
        /// one. Its verifier's Accepted fires with registry 2, so the app can keep it for the next start.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Registry_AcceptedEvent_RaisedWhenAHandshakeDeliversANewerRegistry()
        {
            var h = await NewHiveAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var members = new[] { new SwarmMember(a.PublicKey, SwarmRole.Worker, 10, "a", 1), new SwarmMember(b.PublicKey, SwarmRole.Worker, 10, "b", 1) };
            var r1 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, members, new[] { Owner(h.Root) }, NoRevocations);
            var r2 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 2, members, new[] { Owner(h.Root) }, NoRevocations);
            var va = new RegistryVerifier(Crypto, h.HiveId, h.Root.PublicKey);
            Expect(await va.AcceptAsync(r2.ToWire()) == RegistryDecision.Accepted, "a's registry 2");
            var vb = new RegistryVerifier(Crypto, h.HiveId, h.Root.PublicKey);
            Expect(await vb.AcceptAsync(r1.ToWire()) == RegistryDecision.Accepted, "b's registry 1");
            var learned = new TaskCompletionSource<ulong>(TaskCreationOptions.RunContinuationsAsynchronously);
            vb.Accepted += r => learned.TrySetResult(r.Seq);
            using var link = await SwarmLink.ConnectAsync(Crypto, a, va, b, vb);
            var got = await Task.WhenAny(learned.Task, Task.Delay(10000)) == learned.Task ? learned.Task.Result : 0UL;
            Expect(got == 2 && vb.Current!.Seq == 2, $"b did not raise Accepted for registry 2 from the handshake (got {got}, b holds seq {vb.Current?.Seq})");
        }

        /// <summary>An equal or lower sequence is rejected once a registry is current.</summary>
        [TestMethod]
        public async Task Registry_Rejects_NotNewer()
        {
            var h = await NewHiveAsync();
            var r5 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 5, Array.Empty<SwarmMember>(), new[] { Owner(h.Root) }, NoRevocations);
            await ExpectDecision(h.Device, r5.ToWire(), RegistryDecision.Accepted, "seq 5");
            var r5again = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 5, new[] { Member(new byte[32]) }, new[] { Owner(h.Root) }, NoRevocations);
            await ExpectDecision(h.Device, r5.ToWire(), RegistryDecision.NotNewer, "the same registry again");
            // Two different ones with one seq: one of them stands, whichever came first (more: Fork_SameNumber_EveryDeviceKeepsTheSame).
            var other = new RegistryVerifier(Crypto, h.HiveId, h.Root.PublicKey);
            await ExpectDecision(other, r5again.ToWire(), RegistryDecision.Accepted, "the other registry with seq 5");
            var (one, two) = (await h.Device.AcceptAsync(r5again.ToWire()), await other.AcceptAsync(r5.ToWire()));
            Expect(one != two && (one, two) is (RegistryDecision.Accepted, RegistryDecision.NotNewer) or (RegistryDecision.NotNewer, RegistryDecision.Accepted), $"equal seq: one must stand and the other not, got {one} and {two}");
            Expect(h.Device.Current!.ToWire().AsSpan().SequenceEqual(other.Current!.ToWire()), "equal seq: two devices kept different registries");
            var r4 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 4, new[] { Member(new byte[32]) }, new[] { Owner(h.Root) }, NoRevocations);
            await ExpectDecision(h.Device, r4.ToWire(), RegistryDecision.NotNewer, "lower seq");
            var h2 = await NewHiveAsync();
            var r0 = await SwarmRegistry.CreateSignedAsync(h2.Root, h2.HiveId, 0, Array.Empty<SwarmMember>(), new[] { Owner(h2.Root) }, NoRevocations);
            await ExpectDecision(h2.Device, r0.ToWire(), RegistryDecision.NotNewer, "first registry with seq 0");
        }

        /// <summary>A registry for another hive is rejected even when correctly signed.</summary>
        [TestMethod]
        public async Task Registry_Rejects_WrongHive()
        {
            var h = await NewHiveAsync();
            var other = await NewHiveAsync();
            var reg = await SwarmRegistry.CreateSignedAsync(h.Root, other.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(h.Root) }, NoRevocations);
            await ExpectDecision(h.Device, reg.ToWire(), RegistryDecision.WrongHive, "other hive's id");
        }

        /// <summary>
        /// With no current registry, a validly signed registry from any key other than the pinned root is rejected: there
        /// is no "accept anything when empty" path. Once current, a key that is not a listed owner is also rejected.
        /// </summary>
        [TestMethod]
        public async Task Registry_Rejects_SignerNotAuthorized()
        {
            var h = await NewHiveAsync();
            var stranger = await SwarmKey.GenerateAsync(Crypto);
            var fromStranger = await SwarmRegistry.CreateSignedAsync(stranger, h.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(stranger) }, NoRevocations);
            await ExpectDecision(h.Device, fromStranger.ToWire(), RegistryDecision.SignerNotAuthorized, "empty device, non-root signer");

            var first = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(h.Root) }, NoRevocations);
            await ExpectDecision(h.Device, first.ToWire(), RegistryDecision.Accepted, "root's first registry");
            var stranger2 = await SwarmRegistry.CreateSignedAsync(stranger, h.HiveId, 2, Array.Empty<SwarmMember>(), new[] { Owner(stranger) }, NoRevocations);
            await ExpectDecision(h.Device, stranger2.ToWire(), RegistryDecision.SignerNotAuthorized, "signer not listed as an owner");
        }

        /// <summary>A second owner listed in the current registry may sign the next one.</summary>
        [TestMethod]
        public async Task Registry_Accepts_SecondListedOwner()
        {
            var h = await NewHiveAsync();
            var second = await SwarmKey.GenerateAsync(Crypto);
            var r1 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(h.Root), Owner(second) }, NoRevocations);
            await ExpectDecision(h.Device, r1.ToWire(), RegistryDecision.Accepted, "root adds a second owner");
            var r2 = await SwarmRegistry.CreateSignedAsync(second, h.HiveId, 2, new[] { Member(new byte[32]) }, new[] { Owner(h.Root), Owner(second) }, NoRevocations);
            await ExpectDecision(h.Device, r2.ToWire(), RegistryDecision.Accepted, "second owner signs");
        }

        /// <summary>An owner revoked in the CURRENT registry can no longer sign, even though it is still listed.</summary>
        [TestMethod]
        public async Task Registry_Rejects_RevokedOwnerSigner()
        {
            var h = await NewHiveAsync();
            var second = await SwarmKey.GenerateAsync(Crypto);
            var r1 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(h.Root), Owner(second) },
                new[] { new SwarmRevocation(second.PublicKey, 2, "lost") });
            await ExpectDecision(h.Device, r1.ToWire(), RegistryDecision.Accepted, "registry revoking the second owner");
            var r2 = await SwarmRegistry.CreateSignedAsync(second, h.HiveId, 2, Array.Empty<SwarmMember>(), new[] { Owner(h.Root), Owner(second) }, NoRevocations);
            await ExpectDecision(h.Device, r2.ToWire(), RegistryDecision.SignerRevoked, "revoked owner signs");
        }

        /// <summary>A registry that leaves no unrevoked owner is rejected.</summary>
        [TestMethod]
        public async Task Registry_Rejects_NoOwners()
        {
            var h = await NewHiveAsync();
            var none = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, Array.Empty<SwarmMember>(), Array.Empty<SwarmOwner>(), NoRevocations);
            await ExpectDecision(h.Device, none.ToWire(), RegistryDecision.NoOwners, "empty owner list");
            var allRevoked = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(h.Root) },
                new[] { new SwarmRevocation(h.Root.PublicKey, 2, "self") });
            await ExpectDecision(h.Device, allRevoked.ToWire(), RegistryDecision.NoOwners, "only owner revoked");
        }

        /// <summary>Bytes that are not a registry are rejected as malformed, not thrown.</summary>
        [TestMethod]
        public async Task Registry_Rejects_Malformed()
        {
            var h = await NewHiveAsync();
            await ExpectDecision(h.Device, new byte[] { 1, 2, 3 }, RegistryDecision.Malformed, "three random bytes");
            var reg = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(h.Root) }, NoRevocations);
            var wire = reg.ToWire();
            await ExpectDecision(h.Device, wire.Concat(new byte[] { 0 }).ToArray(), RegistryDecision.Malformed, "valid registry plus a trailing byte");
        }

        /// <summary>HasRole reads the verified registry: a revoked member has no role, a worker is not a coordinator.</summary>
        [TestMethod]
        public async Task Registry_HasRole_HonorsRoleAndRevocation()
        {
            var h = await NewHiveAsync();
            var worker = (await SwarmKey.GenerateAsync(Crypto)).PublicKey;
            var coord = (await SwarmKey.GenerateAsync(Crypto)).PublicKey;
            var gone = (await SwarmKey.GenerateAsync(Crypto)).PublicKey;
            var reg = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1,
                new[] { Member(worker), Member(coord, SwarmRole.Coordinator), Member(gone, SwarmRole.Admin) },
                new[] { Owner(h.Root) }, new[] { new SwarmRevocation(gone, 2, "stolen") });
            await ExpectDecision(h.Device, reg.ToWire(), RegistryDecision.Accepted, "registry");
            var cur = h.Device.Current!;
            Expect(cur.HasRole(worker, SwarmRole.Worker), "worker lacks Worker");
            Expect(!cur.HasRole(worker, SwarmRole.Coordinator), "worker has Coordinator");
            Expect(cur.HasRole(coord, SwarmRole.Coordinator), "coordinator lacks Coordinator");
            Expect(!cur.HasRole(gone, SwarmRole.Worker), "revoked admin still has a role");
            Expect(!cur.HasRole(new byte[32], SwarmRole.Worker), "an unknown key has a role");
        }

        /// <summary>
        /// A root revoked in the current registry cannot rotate the pin (Data, 2026-12-01): a co-owner revokes a stolen root key,
        /// and the thief's rotation to a key of its own is refused, so the thief's key never signs as root. The pin also never
        /// moves to a key the current registry revokes.
        /// </summary>
        [TestMethod]
        public async Task RootRotation_RefusedOnceTheRootIsRevoked()
        {
            var h = await NewHiveAsync();
            var coOwner = await SwarmKey.GenerateAsync(Crypto);
            var thief = await SwarmKey.GenerateAsync(Crypto);
            var r1 = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(h.Root), Owner(coOwner) }, NoRevocations);
            await ExpectDecision(h.Device, r1.ToWire(), RegistryDecision.Accepted, "root adds a co-owner");
            var r2 = await SwarmRegistry.CreateSignedAsync(coOwner, h.HiveId, 2, Array.Empty<SwarmMember>(), new[] { Owner(h.Root), Owner(coOwner) },
                new[] { new SwarmRevocation(h.Root.PublicKey, 2, "stolen") });
            await ExpectDecision(h.Device, r2.ToWire(), RegistryDecision.Accepted, "co-owner revokes the stolen root");

            var takeover = await RootRotation.CreateSignedAsync(h.Root, h.HiveId, thief.PublicKey, 1);
            var r = await h.Device.AcceptRootRotationAsync(takeover.ToWire());
            Expect(r == RegistryDecision.SignerRevoked, $"rotation signed by the revoked root: expected SignerRevoked, got {r}");
            Expect(h.Device.PinnedRoot.AsSpan().SequenceEqual(h.Root.PublicKey), "a refused rotation changed the pin");
            var fromThief = await SwarmRegistry.CreateSignedAsync(thief, h.HiveId, 3, Array.Empty<SwarmMember>(), new[] { Owner(thief) },
                new[] { new SwarmRevocation(coOwner.PublicKey, 3, "takeover") });
            await ExpectDecision(h.Device, fromThief.ToWire(), RegistryDecision.SignerNotAuthorized, "the thief's key signs a registry");

            // The pin never moves to a revoked key, even when the current root (not revoked) signs the rotation.
            var h2 = await NewHiveAsync();
            var revokedKey = await SwarmKey.GenerateAsync(Crypto);
            var q1 = await SwarmRegistry.CreateSignedAsync(h2.Root, h2.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(h2.Root) },
                new[] { new SwarmRevocation(revokedKey.PublicKey, 1, "lost") });
            await ExpectDecision(h2.Device, q1.ToWire(), RegistryDecision.Accepted, "registry revoking a key");
            r = await h2.Device.AcceptRootRotationAsync((await RootRotation.CreateSignedAsync(h2.Root, h2.HiveId, revokedKey.PublicKey, 1)).ToWire());
            Expect(r == RegistryDecision.SignerRevoked, $"rotation to a revoked key: expected SignerRevoked, got {r}");
            Expect(h2.Device.PinnedRoot.AsSpan().SequenceEqual(h2.Root.PublicKey), "the pin moved to a revoked key");
        }

        /// <summary>
        /// The pin changes only through a rotation signed by the current root that names it as the old root. After a
        /// rotation, the new root signs registries and the old root no longer counts as root.
        /// </summary>
        [TestMethod]
        public async Task RootRotation_OnlyFromCurrentRoot()
        {
            var h = await NewHiveAsync();
            var next = await SwarmKey.GenerateAsync(Crypto);
            var stranger = await SwarmKey.GenerateAsync(Crypto);

            var forged = await RootRotation.CreateSignedAsync(stranger, h.HiveId, next.PublicKey, 1);
            var r = await h.Device.AcceptRootRotationAsync(forged.ToWire());
            Expect(r == RegistryDecision.SignerNotAuthorized, $"rotation signed by a stranger: expected SignerNotAuthorized, got {r}");
            Expect(h.Device.PinnedRoot.AsSpan().SequenceEqual(h.Root.PublicKey), "a rejected rotation changed the pin");

            var real = await RootRotation.CreateSignedAsync(h.Root, h.HiveId, next.PublicKey, 1);
            var tampered = real with { NewRoot = stranger.PublicKey };
            r = await h.Device.AcceptRootRotationAsync(tampered.ToWire());
            Expect(r == RegistryDecision.BadSignature, $"rotation with its successor swapped after signing: expected BadSignature, got {r}");

            r = await h.Device.AcceptRootRotationAsync(real.ToWire());
            Expect(r == RegistryDecision.Accepted, $"rotation from the current root: expected Accepted, got {r}");
            Expect(h.Device.PinnedRoot.AsSpan().SequenceEqual(next.PublicKey), "the pin did not move to the new root");
            r = await h.Device.AcceptRootRotationAsync(real.ToWire());
            Expect(r == RegistryDecision.NotNewer, $"replayed rotation: expected NotNewer, got {r}");

            var fromOld = await SwarmRegistry.CreateSignedAsync(h.Root, h.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(h.Root) }, NoRevocations);
            await ExpectDecision(h.Device, fromOld.ToWire(), RegistryDecision.SignerNotAuthorized, "old root signs after rotation");
            var fromNew = await SwarmRegistry.CreateSignedAsync(next, h.HiveId, 1, Array.Empty<SwarmMember>(), new[] { Owner(next) }, NoRevocations);
            await ExpectDecision(h.Device, fromNew.ToWire(), RegistryDecision.Accepted, "new root signs");
        }
    }
}
