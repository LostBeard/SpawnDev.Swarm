using System.Security.Cryptography;
using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.SpawnJS.Cryptography;

namespace SpawnDev.Swarm.Handshake
{
    /// <summary>Why a handshake failed. Each check has its own value so a test can prove which one fired.</summary>
    public enum HandshakeFailure
    {
        /// <summary>No failure.</summary>
        None,
        /// <summary>The handshake did not complete within the timeout.</summary>
        Timeout,
        /// <summary>The channel closed before the handshake completed.</summary>
        ChannelClosed,
        /// <summary>The peer sent a Reject frame.</summary>
        PeerRejected,
        /// <summary>A frame could not be decoded.</summary>
        Malformed,
        /// <summary>A frame arrived out of order or of a type not allowed before authentication.</summary>
        UnexpectedFrame,
        /// <summary>The peer's handshake version is below this side's minimum.</summary>
        VersionTooOld,
        /// <summary>The peer is in a different hive.</summary>
        WrongHive,
        /// <summary>This device has no verified registry yet, so it cannot judge membership.</summary>
        NotPaired,
        /// <summary>The peer's newer registry failed verification.</summary>
        RegistryRejected,
        /// <summary>The peer's device key is not an enrolled member.</summary>
        PeerNotEnrolled,
        /// <summary>The peer's device key is revoked.</summary>
        PeerRevoked,
        /// <summary>The connection has no verified DTLS fingerprints.</summary>
        NoFingerprints,
        /// <summary>The peer's proof did not verify: wrong key, a replay, or a man in the middle.</summary>
        BadProof,
    }

    /// <summary>The outcome of a handshake.</summary>
    public sealed record SwarmHandshakeResult(HandshakeFailure Failure, string Detail, byte[]? PeerDevicePublicKey, SwarmRole? PeerRole)
    {
        /// <summary>True when the peer is authenticated.</summary>
        public bool Succeeded => Failure == HandshakeFailure.None;
    }

    /// <summary>
    /// The Swarm handshake (PLAN-Swarm.md, "Handshake"), run by BOTH sides of a connection at the same time, before any other
    /// message is accepted. It proves the peer holds an enrolled, unrevoked device key ON THIS CONNECTION: the proof signs
    /// the hash of both Hello messages together with the connection's DTLS fingerprints as the signer sees them, and the
    /// verifier rebuilds those bytes from its own view. A man in the middle terminates DTLS separately on each side, so the
    /// two sides see different fingerprints and the proof fails; a proof replayed from another connection carries other
    /// nonces and other fingerprints and fails the same way.
    /// </summary>
    public sealed class SwarmHandshake
    {
        private readonly IPortableCrypto _crypto;
        private readonly SwarmKey _deviceKey;
        private readonly RegistryVerifier _verifier;

        /// <summary>The lowest peer handshake version accepted. A peer never falls back to an older handshake.</summary>
        public ushort MinimumVersion { get; init; } = SwarmHello.CurrentVersion;

        /// <summary>The version this side announces (settable only so tests can play an old peer).</summary>
        public ushort AnnouncedVersion { get; init; } = SwarmHello.CurrentVersion;

        /// <summary>How long the whole handshake may take.</summary>
        public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(15);

        /// <summary>Creates a handshake for this device.</summary>
        public SwarmHandshake(IPortableCrypto crypto, SwarmKey deviceKey, RegistryVerifier verifier)
        {
            if (!deviceKey.CanSign) throw new ArgumentException("The device key must hold its private key.", nameof(deviceKey));
            _crypto = crypto;
            _deviceKey = deviceKey;
            _verifier = verifier;
        }

        /// <summary>Runs the handshake on <paramref name="channel"/>. On failure the peer is sent a Reject and the channel is closed.</summary>
        public async Task<SwarmHandshakeResult> RunAsync(ISwarmControlChannel channel, CancellationToken cancellationToken = default)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(Timeout);
            SwarmHandshakeResult result;
            try
            {
                result = await RunCoreAsync(channel, timeout.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                result = Fail(HandshakeFailure.Timeout, $"no completion within {Timeout.TotalSeconds:0.#} s");
            }
            catch (InvalidOperationException ex)
            {
                result = Fail(HandshakeFailure.ChannelClosed, ex.Message);
            }
            catch (CanonicalFormatException ex)
            {
                result = Fail(HandshakeFailure.Malformed, ex.Message);
            }

            if (!result.Succeeded)
            {
                if (result.Failure is not (HandshakeFailure.PeerRejected or HandshakeFailure.ChannelClosed))
                {
                    try { channel.Send(new SwarmFrame(SwarmFrameType.Reject, HandshakeTranscript.RejectBody(result.Failure.ToString())).ToBytes()); } catch { }
                }
                channel.Close();
            }
            return result;
        }

        private async Task<SwarmHandshakeResult> RunCoreAsync(ISwarmControlChannel channel, CancellationToken ct)
        {
            var current = _verifier.Current;
            if (current == null) return Fail(HandshakeFailure.NotPaired, "this device has no verified registry");

            // 1. Hello, both directions.
            var myHelloBytes = new SwarmHello(AnnouncedVersion, _verifier.HiveId, _deviceKey.PublicKey, RandomNumberGenerator.GetBytes(32), current.Seq).ToBytes();
            channel.Send(new SwarmFrame(SwarmFrameType.Hello, myHelloBytes).ToBytes());

            var frame = await NextAsync(channel, ct);
            if (frame.Type == SwarmFrameType.Reject) return Fail(HandshakeFailure.PeerRejected, HandshakeTranscript.ReadReject(frame.Body));
            if (frame.Type != SwarmFrameType.Hello) return Fail(HandshakeFailure.UnexpectedFrame, $"expected Hello, got {frame.Type}");
            var peerHelloBytes = frame.Body;
            var peer = SwarmHello.Parse(peerHelloBytes);
            if (peer.Version < MinimumVersion) return Fail(HandshakeFailure.VersionTooOld, $"peer version {peer.Version} < minimum {MinimumVersion}");
            if (!peer.HiveId.AsSpan().SequenceEqual(_verifier.HiveId)) return Fail(HandshakeFailure.WrongHive, "peer is in another hive");

            // 2. Registry sync: the side with the newer registry sends it; the other verifies it before judging membership.
            if (current.Seq > peer.RegistrySeq)
            {
                channel.Send(new SwarmFrame(SwarmFrameType.Registry, current.ToWire()).ToBytes());
            }
            else if (peer.RegistrySeq > current.Seq)
            {
                frame = await NextAsync(channel, ct);
                if (frame.Type == SwarmFrameType.Reject) return Fail(HandshakeFailure.PeerRejected, HandshakeTranscript.ReadReject(frame.Body));
                if (frame.Type != SwarmFrameType.Registry) return Fail(HandshakeFailure.UnexpectedFrame, $"expected Registry, got {frame.Type}");
                var decision = await _verifier.AcceptAsync(frame.Body);
                if (decision != RegistryDecision.Accepted) return Fail(HandshakeFailure.RegistryRejected, decision.ToString());
            }

            // 3. Membership, against the (possibly just updated) verified registry.
            var registry = _verifier.Current!;
            if (registry.IsRevoked(peer.DevicePublicKey)) return Fail(HandshakeFailure.PeerRevoked, "peer device key is revoked");
            var member = registry.Members.FirstOrDefault(m => m.DevicePublicKey.AsSpan().SequenceEqual(peer.DevicePublicKey));
            if (member == null) return Fail(HandshakeFailure.PeerNotEnrolled, "peer device key is not enrolled");

            // 4. Proof over the transcript and THIS connection's verified fingerprints.
            var fps = await channel.GetVerifiedFingerprintsAsync();
            if (fps == null) return Fail(HandshakeFailure.NoFingerprints, "DTLS has not completed on this connection");
            var transcript = await _crypto.Digest("SHA-256", HandshakeTranscript.TranscriptInput(myHelloBytes, _deviceKey.PublicKey, peerHelloBytes, peer.DevicePublicKey));
            var proof = await _deviceKey.SignAsync(HandshakeTranscript.ProofInput(transcript, fps.Local, fps.Remote));
            channel.Send(new SwarmFrame(SwarmFrameType.Proof, proof).ToBytes());

            frame = await NextAsync(channel, ct);
            if (frame.Type == SwarmFrameType.Reject) return Fail(HandshakeFailure.PeerRejected, HandshakeTranscript.ReadReject(frame.Body));
            if (frame.Type != SwarmFrameType.Proof) return Fail(HandshakeFailure.UnexpectedFrame, $"expected Proof, got {frame.Type}");
            // The peer signed with ITS local first; from here that is our remote.
            var expected = HandshakeTranscript.ProofInput(transcript, fps.Remote, fps.Local);
            if (!await SwarmKey.VerifyAsync(_crypto, peer.DevicePublicKey, expected, frame.Body))
                return Fail(HandshakeFailure.BadProof, "the proof does not verify for this connection");

            return new SwarmHandshakeResult(HandshakeFailure.None, "authenticated", peer.DevicePublicKey, member.Role);
        }

        private static async Task<SwarmFrame> NextAsync(ISwarmControlChannel channel, CancellationToken ct) =>
            SwarmFrame.Parse(await channel.ReceiveAsync(ct));

        private static SwarmHandshakeResult Fail(HandshakeFailure failure, string detail) => new(failure, detail, null, null);
    }
}
