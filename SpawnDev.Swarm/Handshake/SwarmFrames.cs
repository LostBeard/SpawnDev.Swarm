using SpawnDev.RTC;
using SpawnDev.Swarm.Canonical;

namespace SpawnDev.Swarm.Handshake
{
    /// <summary>Control-channel frame types. A frame is one data-channel message: a type byte, then a canonical body.</summary>
    public enum SwarmFrameType : byte
    {
        /// <summary>Opens the handshake: version, hive, device key, nonce, registry seq.</summary>
        Hello = 1,
        /// <summary>
        /// A registry wire form, sent by the side whose registry is newer. Between two handshake 5 peers: { more: bool, registry }, one
        /// frame for each registry of <see cref="Registry.RegistryVerifier.CurrentProof"/> and last the current one (more = false).
        /// </summary>
        Registry = 2,
        /// <summary>The handshake proof: a device signature over the transcript and the connection's DTLS fingerprints.</summary>
        Proof = 3,
        /// <summary>The sender is closing the handshake; the body is a reason.</summary>
        Reject = 4,
        /// <summary>The sender's root rotation chain, each rotation with its era registry (handshake version 3), and what proves that (5).</summary>
        Rotations = 5,
    }

    /// <summary>A decoded control frame.</summary>
    public sealed record SwarmFrame(SwarmFrameType Type, byte[] Body)
    {
        /// <summary>The bytes sent as one data-channel message.</summary>
        public byte[] ToBytes()
        {
            var bytes = new byte[Body.Length + 1];
            bytes[0] = (byte)Type;
            Body.CopyTo(bytes, 1);
            return bytes;
        }

        /// <summary>Splits a data-channel message into its type and body.</summary>
        public static SwarmFrame Parse(byte[] message)
        {
            if (message.Length < 1) throw new CanonicalFormatException("Empty control frame.");
            var type = message[0];
            if (type < (byte)SwarmFrameType.Hello || type > (byte)SwarmFrameType.Rotations) throw new CanonicalFormatException($"Unknown control frame type {type}.");
            return new SwarmFrame((SwarmFrameType)type, message.AsSpan(1).ToArray());
        }
    }

    /// <summary>The handshake's opening message. Its exact bytes enter the transcript hash, so every field is covered by the proof.</summary>
    public sealed record SwarmHello(ushort Version, byte[] HiveId, byte[] DevicePublicKey, byte[] Nonce, ulong RegistrySeq)
    {
        /// <summary>The handshake protocol version this build speaks.</summary>
        // 2: sessions send heartbeats (SwarmSession type 4). A 1 peer treats a heartbeat as a Seq violation, so 1 and 2 refuse
        // each other here (VersionTooOld) rather than closing mid-session.
        // 3: after Hello both sides send their root rotation chain (Rotations frame), so a member pinned to an older root follows
        // a takeover. The Hello format is unchanged, so a 2 peer still parses a 3 Hello and receives a clean Reject(VersionTooOld).
        // 4: the session takes registry pushes (SwarmRegistrySync, service type 18 with the chain); a 3 peer is still accepted
        // (MinimumSupportedVersion) and is simply never sent one (it would close the session on the unknown type).
        // 5: registries travel with what proves them (RegistryExchange): the Registry step is one frame for each registry, oldest
        // first, and the Rotations frame and the pushes carry proofs. Both sides use the forms of the lower of the two versions.
        public const ushort CurrentVersion = 5;

        /// <summary>The oldest version this build still talks to (0.3.0 members announce 3).</summary>
        public const ushort MinimumSupportedVersion = 3;

        /// <summary>Canonical body bytes.</summary>
        public byte[] ToBytes() =>
            new CanonicalWriter().Tag(HandshakeTags.Hello).U16(Version).Bytes(HiveId).Bytes(DevicePublicKey).Bytes(Nonce).U64(RegistrySeq).ToArray();

        /// <summary>Decodes and checks field sizes.</summary>
        public static SwarmHello Parse(byte[] body)
        {
            var r = new CanonicalReader(body, maxLength: 1024).ExpectTag(HandshakeTags.Hello);
            var hello = new SwarmHello(r.U16(), r.Bytes(), r.Bytes(), r.Bytes(), r.U64());
            r.End();
            if (hello.HiveId.Length != 32) throw new CanonicalFormatException("Hello hive id is not 32 bytes.");
            if (hello.DevicePublicKey.Length != 32) throw new CanonicalFormatException("Hello device key is not 32 bytes.");
            if (hello.Nonce.Length != 32) throw new CanonicalFormatException("Hello nonce is not 32 bytes.");
            return hello;
        }
    }

    /// <summary>Domain tags for the handshake's signed and hashed structures.</summary>
    public static class HandshakeTags
    {
        /// <summary>The Hello message.</summary>
        public const string Hello = "SpawnDev.Swarm/v1/hello";
        /// <summary>The transcript over both Hellos.</summary>
        public const string Transcript = "SpawnDev.Swarm/v1/transcript";
        /// <summary>The proof signature input.</summary>
        public const string Proof = "SpawnDev.Swarm/v1/handshake";
        /// <summary>A reject reason.</summary>
        public const string Reject = "SpawnDev.Swarm/v1/reject";
        /// <summary>The Rotations frame body.</summary>
        public const string Rotations = "SpawnDev.Swarm/v1/rotations";
    }

    /// <summary>The transcript and proof inputs, built identically on both sides.</summary>
    public static class HandshakeTranscript
    {
        /// <summary>
        /// The bytes hashed into the transcript: both Hellos' exact bytes, ordered by device public key so both sides compute
        /// the same value whoever sent first.
        /// </summary>
        public static byte[] TranscriptInput(byte[] helloA, byte[] keyA, byte[] helloB, byte[] keyB)
        {
            var aFirst = keyA.AsSpan().SequenceCompareTo(keyB) < 0;
            var (first, second) = aFirst ? (helloA, helloB) : (helloB, helloA);
            return new CanonicalWriter().Tag(HandshakeTags.Transcript).Bytes(first).Bytes(second).ToArray();
        }

        /// <summary>
        /// The bytes a device signs: the transcript hash and the connection's DTLS fingerprints as the SIGNER sees them
        /// (its own certificate first). The verifier rebuilds this from its own view with the two fingerprints swapped.
        /// </summary>
        public static byte[] ProofInput(byte[] transcriptHash, RTCCertificateFingerprint signerLocal, RTCCertificateFingerprint signerRemote) =>
            new CanonicalWriter()
                .Tag(HandshakeTags.Proof)
                .Bytes(transcriptHash)
                .String(signerLocal.Algorithm).String(signerLocal.Hex)
                .String(signerRemote.Algorithm).String(signerRemote.Hex)
                .ToArray();

        /// <summary>A reject body.</summary>
        public static byte[] RejectBody(string reason) => new CanonicalWriter().Tag(HandshakeTags.Reject).String(reason).ToArray();

        /// <summary>Reads a reject body; an unreadable one yields a placeholder rather than throwing.</summary>
        public static string ReadReject(byte[] body)
        {
            try { var r = new CanonicalReader(body, maxLength: 4096).ExpectTag(HandshakeTags.Reject); var s = r.String(); r.End(); return s; }
            catch (CanonicalFormatException) { return "(unreadable reject reason)"; }
        }
    }
}
