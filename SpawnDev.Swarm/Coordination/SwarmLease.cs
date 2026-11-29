using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Identity;

namespace SpawnDev.Swarm.Coordination
{
    /// <summary>
    /// The coordinator lease (PLAN-Swarm.md, "Coordination: term and lease"): <paramref name="Coordinator"/> coordinates the
    /// hive for <paramref name="Term"/>, for <paramref name="DurationMs"/> after each receiver RECEIVES it.
    /// <para>The lease carries a duration, never an absolute expiry: browser clocks drift, so each receiver times the lease
    /// on its own monotonic clock from the moment of receipt (Data, 2026-11-29).</para>
    /// <para><paramref name="Renewal"/> counts the holder's renewals within one term and must strictly increase, so a replayed
    /// renewal cannot keep a dead coordinator's lease alive. Term (and Renewal within a term) are the lease's monotonic
    /// fields: a replay of anything older than what a member holds is rejected.</para>
    /// <para>Signed either by the coordinator's own device key (<paramref name="Signer"/> equals <paramref name="Coordinator"/>),
    /// or by an owner key: an owner override naming a member at a new term.</para>
    /// </summary>
    public sealed record SwarmLease(
        byte[] HiveId,
        ulong Term,
        ulong Renewal,
        byte[] Coordinator,
        uint DurationMs,
        byte[] Signer,
        SignatureAlgorithm Algorithm,
        byte[] Signature)
    {
        /// <summary>The canonical bytes the signature covers.</summary>
        public byte[] ToSignedBytes() =>
            new CanonicalWriter()
                .Tag(DomainTags.Lease)
                .Bytes(HiveId)
                .U64(Term)
                .U64(Renewal)
                .Bytes(Coordinator)
                .U32(DurationMs)
                .Bytes(Signer)
                .U8((byte)Algorithm)
                .ToArray();

        /// <summary>The wire form: the signed bytes, then the signature.</summary>
        public byte[] ToWire() => new CanonicalWriter().Bytes(ToSignedBytes()).Bytes(Signature).ToArray();

        /// <summary>True when the lease is an owner override (signed by a key other than the coordinator's).</summary>
        public bool IsOverride => !Signer.AsSpan().SequenceEqual(Coordinator);

        /// <summary>Decodes the wire form. Decoding checks the format only; trust comes from <see cref="SwarmCoordinator"/>.</summary>
        public static SwarmLease FromWire(byte[] wire)
        {
            var outer = new CanonicalReader(wire, maxLength: 1024);
            var signed = outer.Bytes();
            var sig = outer.Bytes();
            outer.End();
            var r = new CanonicalReader(signed, maxLength: 1024).ExpectTag(DomainTags.Lease);
            var hive = r.Bytes(); var term = r.U64(); var renewal = r.U64(); var coordinator = r.Bytes(); var duration = r.U32();
            var signer = r.Bytes(); var alg = r.U8();
            r.End();
            if (alg != (byte)SignatureAlgorithm.Ed25519) throw new CanonicalFormatException($"Unknown signature algorithm {alg}.");
            if (coordinator.Length != 32 || signer.Length != 32) throw new CanonicalFormatException("A lease key is not 32 bytes.");
            if (duration == 0) throw new CanonicalFormatException("A lease has no duration.");
            return new SwarmLease(hive, term, renewal, coordinator, duration, signer, SignatureAlgorithm.Ed25519, sig);
        }

        /// <summary>Creates a lease signed by <paramref name="signer"/> (the coordinator's device key, or an owner key for an override).</summary>
        public static async Task<SwarmLease> CreateSignedAsync(SwarmKey signer, byte[] hiveId, ulong term, ulong renewal, byte[] coordinator, uint durationMs)
        {
            var unsigned = new SwarmLease(hiveId, term, renewal, (byte[])coordinator.Clone(), durationMs, signer.PublicKey, SignatureAlgorithm.Ed25519, Array.Empty<byte>());
            return unsigned with { Signature = await signer.SignAsync(unsigned.ToSignedBytes()) };
        }
    }
}
