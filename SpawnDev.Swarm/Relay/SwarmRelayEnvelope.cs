using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Identity;

namespace SpawnDev.Swarm.Relay
{
    /// <summary>
    /// A message that travels beyond the direct link (PLAN-Swarm, "Relaying"). The ORIGIN signs the canonical bytes of everything
    /// except <see cref="Hops"/> and <see cref="AgeMs"/>, which each forwarder updates. The hive id is in the signed bytes, so a relay
    /// cannot be replayed into another hive.
    /// <para><see cref="Hops"/> and <see cref="AgeMs"/> are unsigned (Data's review): a forwarder that resets Hops only adds duplicates
    /// (the seen window still stops loops); one that understates AgeMs stretches a relayed lease by at most what it hid. Both are within
    /// the trust the plan gives enrolled members.</para>
    /// </summary>
    public sealed record SwarmRelayEnvelope(
        byte[] HiveId,
        byte[] Origin,
        byte[] MsgId,
        long IssuedAtUnixMs,
        ushort InnerType,
        byte[] Payload,
        SignatureAlgorithm Algorithm,
        byte[] Signature,
        byte Hops,
        uint AgeMs)
    {
        /// <summary>The largest relayed payload accepted.</summary>
        public const int MaxPayloadBytes = 60 * 1024;

        /// <summary>The canonical bytes the origin signs.</summary>
        public byte[] ToSignedBytes() =>
            new CanonicalWriter()
                .Tag(DomainTags.Relay)
                .Bytes(HiveId)
                .Bytes(Origin)
                .Bytes(MsgId)
                .I64(IssuedAtUnixMs)
                .U16(InnerType)
                .Bytes(Payload)
                .U8((byte)Algorithm)
                .ToArray();

        /// <summary>The wire form: signed bytes, signature, then the unsigned Hops and AgeMs.</summary>
        public byte[] ToWire() => new CanonicalWriter().Bytes(ToSignedBytes()).Bytes(Signature).U8(Hops).U32(AgeMs).ToArray();

        /// <summary>Decodes the wire form (format only; trust comes from <see cref="SwarmRelayer"/>).</summary>
        public static SwarmRelayEnvelope FromWire(byte[] wire)
        {
            var outer = new CanonicalReader(wire, maxLength: MaxPayloadBytes + 1024);
            var signed = outer.Bytes(); var sig = outer.Bytes(); var hops = outer.U8(); var age = outer.U32();
            outer.End();
            var r = new CanonicalReader(signed, maxLength: MaxPayloadBytes + 1024).ExpectTag(DomainTags.Relay);
            var hive = r.Bytes(); var origin = r.Bytes(); var msgId = r.Bytes(); var issued = r.I64(); var inner = r.U16();
            var payload = r.Bytes(); var alg = r.U8();
            r.End();
            if (alg != (byte)SignatureAlgorithm.Ed25519) throw new CanonicalFormatException($"Unknown signature algorithm {alg}.");
            if (hive.Length != 32 || origin.Length != 32 || msgId.Length != 16) throw new CanonicalFormatException("Bad relay field length.");
            if (payload.Length > MaxPayloadBytes) throw new CanonicalFormatException("Relay payload too large.");
            return new SwarmRelayEnvelope(hive, origin, msgId, issued, inner, payload, SignatureAlgorithm.Ed25519, sig, hops, age);
        }

        /// <summary>Creates an envelope signed by <paramref name="origin"/> (this device), with Hops and AgeMs zero.</summary>
        public static async Task<SwarmRelayEnvelope> CreateSignedAsync(SwarmKey origin, byte[] hiveId, byte[] msgId, long issuedAtUnixMs, ushort innerType, byte[] payload)
        {
            var unsigned = new SwarmRelayEnvelope(hiveId, origin.PublicKey, msgId, issuedAtUnixMs, innerType, payload, SignatureAlgorithm.Ed25519, Array.Empty<byte>(), 0, 0);
            return unsigned with { Signature = await origin.SignAsync(unsigned.ToSignedBytes()) };
        }
    }
}
