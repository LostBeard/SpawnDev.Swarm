using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Identity;
using SpawnDev.SpawnJS.Cryptography;

namespace SpawnDev.Swarm.Registry
{
    /// <summary>Why a registry or root rotation was accepted or rejected. Each rule has its own value, so a test can prove which rule fired.</summary>
    public enum RegistryDecision
    {
        /// <summary>Accepted.</summary>
        Accepted,
        /// <summary>The bytes are not a valid canonical encoding.</summary>
        Malformed,
        /// <summary>The hive id does not match this device's hive.</summary>
        WrongHive,
        /// <summary>The sequence is not greater than the current verified one.</summary>
        NotNewer,
        /// <summary>The signer is neither the pinned root nor an owner listed in the current verified registry.</summary>
        SignerNotAuthorized,
        /// <summary>The signer is revoked in the current verified registry.</summary>
        SignerRevoked,
        /// <summary>The signature does not verify over the re-encoded canonical bytes.</summary>
        BadSignature,
        /// <summary>The registry would leave no owner.</summary>
        NoOwners,
    }

    /// <summary>
    /// Applies PLAN-Swarm.md's registry acceptance rules. A device holds its hive id, its pinned root owner key, and its
    /// current verified registry (none before pairing completes). There is no "accept anything when empty" path: with no
    /// current registry, only the pinned root may sign.
    /// </summary>
    public sealed class RegistryVerifier
    {
        private readonly IPortableCrypto _crypto;

        /// <summary>This device's hive id (derived from the original root; it survives root rotation).</summary>
        public byte[] HiveId { get; }

        /// <summary>The pinned root owner public key. It changes only through <see cref="AcceptRootRotationAsync"/>.</summary>
        public byte[] PinnedRoot { get; private set; }

        /// <summary>The current verified registry, or null before the first one is accepted.</summary>
        public SwarmRegistry? Current { get; private set; }

        /// <summary>The sequence of the last accepted root rotation (0 when none).</summary>
        public ulong RootRotationSeq { get; private set; }

        /// <summary>Creates a verifier for a device that pinned <paramref name="pinnedRoot"/> at pairing.</summary>
        public RegistryVerifier(IPortableCrypto crypto, byte[] hiveId, byte[] pinnedRoot)
        {
            _crypto = crypto;
            HiveId = (byte[])hiveId.Clone();
            PinnedRoot = (byte[])pinnedRoot.Clone();
        }

        /// <summary>
        /// Raised after a registry is adopted as <see cref="Current"/> (always strictly newer than the one before), whichever path delivered
        /// it: a handshake, pairing, relayed sync or the app. Lets an app keep the newest registry for its next start (a member that only
        /// kept registries handed to it directly restarted with an older one; Lore, 2026-12-01). Raised synchronously on the accepting
        /// path: handlers must return quickly and not throw (an exception is swallowed so it never fails that path).
        /// </summary>
        public event Action<SwarmRegistry>? Accepted;

        /// <summary>Checks a registry against every rule and adopts it as <see cref="Current"/> only when all pass.</summary>
        public async Task<RegistryDecision> AcceptAsync(byte[] registryWire)
        {
            SwarmRegistry candidate;
            try { candidate = SwarmRegistry.FromWire(registryWire); }
            catch (CanonicalFormatException) { return RegistryDecision.Malformed; }

            var decision = await EvaluateAsync(candidate);
            if (decision == RegistryDecision.Accepted)
            {
                Current = candidate;
                if (Accepted is { } accepted)
                    foreach (Action<SwarmRegistry> handler in accepted.GetInvocationList())
                    {
                        try { handler(candidate); } catch { } // a listener never fails the path that delivered the registry
                    }
            }
            return decision;
        }

        private async Task<RegistryDecision> EvaluateAsync(SwarmRegistry candidate)
        {
            // 1. Same hive.
            if (!candidate.HiveId.AsSpan().SequenceEqual(HiveId)) return RegistryDecision.WrongHive;

            // 2. Strictly newer than the current verified registry. The first one must have seq >= 1.
            if (Current != null ? candidate.Seq <= Current.Seq : candidate.Seq == 0) return RegistryDecision.NotNewer;

            // 3. The signer is the pinned root, or an owner listed in the CURRENT verified registry, and in either case not
            //    revoked in it. Without a current registry only the pinned root qualifies.
            var signerIsRoot = candidate.Signer.AsSpan().SequenceEqual(PinnedRoot);
            if (Current != null && Current.IsRevoked(candidate.Signer)) return RegistryDecision.SignerRevoked;
            var signerIsCurrentOwner = Current != null && Current.IsActiveOwner(candidate.Signer);
            if (!signerIsRoot && !signerIsCurrentOwner) return RegistryDecision.SignerNotAuthorized;

            // 4. The signature verifies over the bytes WE re-encode, never over bytes taken from the wire.
            if (!await SwarmKey.VerifyAsync(_crypto, candidate.Signer, candidate.ToSignedBytes(), candidate.Signature))
                return RegistryDecision.BadSignature;

            // 5. At least one owner remains.
            if (candidate.Owners.Count(o => !candidate.IsRevoked(o.OwnerPublicKey)) == 0) return RegistryDecision.NoOwners;

            return RegistryDecision.Accepted;
        }

        /// <summary>
        /// Re-pins the root: accepted only when signed by the CURRENT pinned root, naming it as the old root, for this hive,
        /// with a sequence greater than the last rotation. Nothing else can change the pin.
        /// </summary>
        public async Task<RegistryDecision> AcceptRootRotationAsync(byte[] rotationWire)
        {
            RootRotation rotation;
            try { rotation = RootRotation.FromWire(rotationWire); }
            catch (CanonicalFormatException) { return RegistryDecision.Malformed; }
            if (!rotation.HiveId.AsSpan().SequenceEqual(HiveId)) return RegistryDecision.WrongHive;
            if (rotation.Seq <= RootRotationSeq) return RegistryDecision.NotNewer;
            if (!rotation.OldRoot.AsSpan().SequenceEqual(PinnedRoot)) return RegistryDecision.SignerNotAuthorized;
            // A root revoked in the current registry cannot rotate the pin, and the pin cannot move to a revoked key. Without
            // this, a thief holding a revoked root key re-pinned to a key of its own, which then signed registries as the root
            // and undid the revocation (Data, 2026-12-01).
            if (Current != null && (Current.IsRevoked(PinnedRoot) || Current.IsRevoked(rotation.NewRoot))) return RegistryDecision.SignerRevoked;
            if (!await SwarmKey.VerifyAsync(_crypto, PinnedRoot, rotation.ToSignedBytes(), rotation.Signature)) return RegistryDecision.BadSignature;
            PinnedRoot = (byte[])rotation.NewRoot.Clone();
            RootRotationSeq = rotation.Seq;
            return RegistryDecision.Accepted;
        }
    }

    /// <summary>A root rotation: the current root names its successor. Signed by the current (old) root.</summary>
    public sealed record RootRotation(byte[] HiveId, byte[] OldRoot, byte[] NewRoot, ulong Seq, byte[] Signature)
    {
        /// <summary>The canonical bytes the signature covers.</summary>
        public byte[] ToSignedBytes() =>
            new CanonicalWriter().Tag(DomainTags.RootRotation).Bytes(HiveId).Bytes(OldRoot).Bytes(NewRoot).U64(Seq).U8((byte)SignatureAlgorithm.Ed25519).ToArray();

        /// <summary>The wire form: signed bytes, then the signature.</summary>
        public byte[] ToWire() => new CanonicalWriter().Bytes(ToSignedBytes()).Bytes(Signature).ToArray();

        /// <summary>Decodes the wire form (format only).</summary>
        public static RootRotation FromWire(byte[] wire)
        {
            var outer = new CanonicalReader(wire);
            var signed = outer.Bytes();
            var sig = outer.Bytes();
            outer.End();
            var r = new CanonicalReader(signed).ExpectTag(DomainTags.RootRotation);
            var hive = r.Bytes(); var oldRoot = r.Bytes(); var newRoot = r.Bytes(); var seq = r.U64(); var alg = r.U8();
            r.End();
            if (alg != (byte)SignatureAlgorithm.Ed25519) throw new CanonicalFormatException($"Unknown signature algorithm {alg}.");
            return new RootRotation(hive, oldRoot, newRoot, seq, sig);
        }

        /// <summary>Creates a rotation signed by the current root key.</summary>
        public static async Task<RootRotation> CreateSignedAsync(SwarmKey currentRoot, byte[] hiveId, byte[] newRoot, ulong seq)
        {
            var unsigned = new RootRotation(hiveId, currentRoot.PublicKey, newRoot, seq, Array.Empty<byte>());
            return unsigned with { Signature = await currentRoot.SignAsync(unsigned.ToSignedBytes()) };
        }
    }
}
