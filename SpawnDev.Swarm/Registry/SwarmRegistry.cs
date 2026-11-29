using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Identity;

namespace SpawnDev.Swarm.Registry
{
    /// <summary>A member's role. Higher values carry more authority.</summary>
    public enum SwarmRole : byte
    {
        /// <summary>Runs work; no management authority.</summary>
        Worker = 0,
        /// <summary>May hold the coordinator lease.</summary>
        Coordinator = 1,
        /// <summary>May request registry changes (an owner signs them).</summary>
        Admin = 2,
        /// <summary>Full authority; signs the registry.</summary>
        Owner = 3,
    }

    /// <summary>An enrolled device.</summary>
    public sealed record SwarmMember(byte[] DevicePublicKey, SwarmRole Role, ushort Priority, string Label, long AddedAtUnixMs);

    /// <summary>An owner key allowed to sign the registry.</summary>
    public sealed record SwarmOwner(byte[] OwnerPublicKey, string Label, long AddedAtUnixMs);

    /// <summary>A revoked key (device or owner).</summary>
    public sealed record SwarmRevocation(byte[] PublicKey, long RevokedAtUnixMs, string Reason);

    /// <summary>
    /// The owner-signed registry: who is enrolled, with what role, who may sign, and who is revoked.
    /// <para>The signature covers <see cref="ToSignedBytes"/>, the canonical encoding of every field except the signature,
    /// and the verifier always re-encodes before checking. <see cref="IssuedAtUnixMs"/> is informational and never trusted.</para>
    /// </summary>
    public sealed record SwarmRegistry(
        byte[] HiveId,
        ulong Seq,
        long IssuedAtUnixMs,
        IReadOnlyList<SwarmMember> Members,
        IReadOnlyList<SwarmOwner> Owners,
        IReadOnlyList<SwarmRevocation> Revocations,
        byte[] Signer,
        SignatureAlgorithm Algorithm,
        byte[] Signature)
    {
        /// <summary>The canonical bytes the signature covers.</summary>
        public byte[] ToSignedBytes() =>
            new CanonicalWriter()
                .Tag(DomainTags.Registry)
                .Bytes(HiveId)
                .U64(Seq)
                .I64(IssuedAtUnixMs)
                .List(Members, (w, m) => w.Bytes(m.DevicePublicKey).U8((byte)m.Role).U16(m.Priority).String(m.Label).I64(m.AddedAtUnixMs))
                .List(Owners, (w, o) => w.Bytes(o.OwnerPublicKey).String(o.Label).I64(o.AddedAtUnixMs))
                .List(Revocations, (w, r) => w.Bytes(r.PublicKey).I64(r.RevokedAtUnixMs).String(r.Reason))
                .Bytes(Signer)
                .U8((byte)Algorithm)
                .ToArray();

        /// <summary>The full wire form: the signed bytes followed by the signature.</summary>
        public byte[] ToWire()
        {
            var signed = ToSignedBytes();
            return new CanonicalWriter().Bytes(signed).Bytes(Signature).ToArray();
        }

        /// <summary>Decodes the wire form. Decoding checks the format only; trust comes from <see cref="RegistryVerifier"/>.</summary>
        public static SwarmRegistry FromWire(byte[] wire)
        {
            var outer = new CanonicalReader(wire);
            var signed = outer.Bytes();
            var signature = outer.Bytes();
            outer.End();

            var r = new CanonicalReader(signed).ExpectTag(DomainTags.Registry);
            var hiveId = r.Bytes();
            var seq = r.U64();
            var issuedAt = r.I64();
            var members = r.List(x => new SwarmMember(x.Bytes(), ToRole(x.U8()), x.U16(), x.String(), x.I64()));
            var owners = r.List(x => new SwarmOwner(x.Bytes(), x.String(), x.I64()));
            var revocations = r.List(x => new SwarmRevocation(x.Bytes(), x.I64(), x.String()));
            var signer = r.Bytes();
            var alg = r.U8();
            r.End();
            if (alg != (byte)SignatureAlgorithm.Ed25519) throw new CanonicalFormatException($"Unknown signature algorithm {alg}.");
            return new SwarmRegistry(hiveId, seq, issuedAt, members, owners, revocations, signer, (SignatureAlgorithm)alg, signature);
        }

        private static SwarmRole ToRole(byte b) => b <= (byte)SwarmRole.Owner ? (SwarmRole)b : throw new CanonicalFormatException($"Unknown role {b}.");

        /// <summary>Builds and signs a registry with an owner key.</summary>
        public static async Task<SwarmRegistry> CreateSignedAsync(
            SwarmKey ownerKey, byte[] hiveId, ulong seq,
            IReadOnlyList<SwarmMember> members, IReadOnlyList<SwarmOwner> owners, IReadOnlyList<SwarmRevocation> revocations,
            long? issuedAtUnixMs = null)
        {
            var unsigned = new SwarmRegistry(hiveId, seq, issuedAtUnixMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                members, owners, revocations, ownerKey.PublicKey, SignatureAlgorithm.Ed25519, Array.Empty<byte>());
            var sig = await ownerKey.SignAsync(unsigned.ToSignedBytes());
            return unsigned with { Signature = sig };
        }

        /// <summary>True when <paramref name="publicKey"/> appears in <see cref="Revocations"/>.</summary>
        public bool IsRevoked(byte[] publicKey) => Revocations.Any(r => r.PublicKey.AsSpan().SequenceEqual(publicKey));

        /// <summary>True when <paramref name="publicKey"/> is a listed owner that is not revoked.</summary>
        public bool IsActiveOwner(byte[] publicKey) => !IsRevoked(publicKey) && Owners.Any(o => o.OwnerPublicKey.AsSpan().SequenceEqual(publicKey));

        /// <summary>
        /// True when <paramref name="devicePublicKey"/> is an enrolled, unrevoked member with at least <paramref name="minimum"/>.
        /// Call this only on a registry that <see cref="RegistryVerifier"/> accepted.
        /// </summary>
        public bool HasRole(byte[] devicePublicKey, SwarmRole minimum)
        {
            if (IsRevoked(devicePublicKey)) return false;
            var m = Members.FirstOrDefault(x => x.DevicePublicKey.AsSpan().SequenceEqual(devicePublicKey));
            return m != null && m.Role >= minimum;
        }
    }
}
