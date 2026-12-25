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
        /// <summary>
        /// The peer refused THIS device's handshake version as too old: this device needs an update. (A peer reports the other
        /// direction as <see cref="VersionTooOld"/>.)
        /// </summary>
        LocalVersionTooOld,
        /// <summary>The peer's rotation chain forks from this device's (a conflicting takeover), or this device has an unresolved conflict.</summary>
        RotationConflict,
        /// <summary>A rotation in the peer's chain failed verification.</summary>
        RotationRejected,
    }

    /// <summary>The outcome of a handshake.</summary>
    public sealed record SwarmHandshakeResult(HandshakeFailure Failure, string Detail, byte[]? PeerDevicePublicKey, SwarmRole? PeerRole)
    {
        /// <summary>The handshake version the peer announced (set on success): what the session may send it.</summary>
        public ushort PeerVersion { get; init; }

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
        public ushort MinimumVersion { get; init; } = SwarmHello.MinimumSupportedVersion;

        // Test hook: runs when the registries are exchanged and this side's proof is still to be sent.
        internal Func<Task>? BeforeProof { get; init; }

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
                if (result.Failure is not (HandshakeFailure.PeerRejected or HandshakeFailure.LocalVersionTooOld or HandshakeFailure.ChannelClosed))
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
            if (frame.Type == SwarmFrameType.Reject) return Rejected(frame);
            if (frame.Type != SwarmFrameType.Hello) return Fail(HandshakeFailure.UnexpectedFrame, $"expected Hello, got {frame.Type}");
            var peerHelloBytes = frame.Body;
            var peer = SwarmHello.Parse(peerHelloBytes);
            if (peer.Version < MinimumVersion) return Fail(HandshakeFailure.VersionTooOld, $"peer version {peer.Version} < minimum {MinimumVersion}");
            if (!peer.HiveId.AsSpan().SequenceEqual(_verifier.HiveId)) return Fail(HandshakeFailure.WrongHive, "peer is in another hive");
            var withProof = Math.Min(peer.Version, AnnouncedVersion) >= RegistryExchange.ProofVersion;

            // What the peer knows when this ends, so that the session's registry sync can send what was adopted here meanwhile.
            var knows = new PeerKnowledge(_verifier.Conflict);

            // 1b. Rotation chains, both directions (version 3): a member pinned to an older root follows a takeover, and two
            //     members that accepted different takeovers out of the same root both detect the fork.
            //     From version 5 on with which registries the sender's current one follows.
            var (myLinks, myHistory) = (_verifier.Links, _verifier.History);
            channel.Send(new SwarmFrame(SwarmFrameType.Rotations, RotationsBody(myLinks, withProof, myHistory)).ToBytes());
            knows.Rotations(myLinks.Select(l => l.Rotation.ToWire()));
            knows.Line(myHistory);
            frame = await NextAsync(channel, ct);
            if (frame.Type == SwarmFrameType.Reject) return Rejected(frame);
            if (frame.Type != SwarmFrameType.Rotations) return Fail(HandshakeFailure.UnexpectedFrame, $"expected Rotations, got {frame.Type}");
            var (rotationFailure, peerHistory) = await ApplyRotationsAsync(frame.Body, withProof, knows);
            if (rotationFailure != null) return rotationFailure;

            // 2. Registry sync: the side with the newer registry sends it; the other verifies it before judging membership.
            //    Who sends is decided by the seqs BOTH Hellos announced (the rotation step may already have advanced a side's
            //    registry with an era registry, so its current seq is not what the peer saw), and the latest registry is sent.
            //    The same number and not the same registry: two owners signed while apart. Both send, and both keep the same one.
            var mySeq = current.Seq;
            var forked = mySeq == peer.RegistrySeq && myHistory.Count > 0 && peerHistory.Count > 0 && !myHistory[^1].Is(peerHistory[^1]);
            if (peerHistory.Count > 0) knows.Holds(peerHistory[^1]);
            else if (mySeq == peer.RegistrySeq) knows.Holds(RegistryRef.Of(current)); // a peer before version 5 cannot say more than the number
            if (mySeq > peer.RegistrySeq || forked)
            {
                var sent = SendRegistry(channel, withProof);
                knows.Holds(sent[^1]);
                knows.Line(sent);
            }
            if (peer.RegistrySeq > mySeq || forked)
            {
                // The registries that prove the newest one come first, each in its own frame (one message stays one registry long).
                var steps = new List<byte[]>();
                byte[] newest;
                while (true)
                {
                    frame = await NextAsync(channel, ct);
                    if (frame.Type == SwarmFrameType.Reject) return Rejected(frame);
                    if (frame.Type != SwarmFrameType.Registry) return Fail(HandshakeFailure.UnexpectedFrame, $"expected Registry, got {frame.Type}");
                    if (!withProof) { newest = frame.Body; break; }
                    var r = new CanonicalReader(frame.Body);
                    var more = r.Bool();
                    newest = r.Bytes();
                    r.End();
                    if (!more) break;
                    if (steps.Count == RegistryVerifier.MaxProofLength) return Fail(HandshakeFailure.Malformed, $"a registry proof of more than {RegistryVerifier.MaxProofLength}");
                    steps.Add(newest);
                }
                var decision = await _verifier.AcceptAsync(newest, steps, withProof ? peerHistory : null);
                if (decision == RegistryDecision.Conflicted) return Fail(HandshakeFailure.RotationConflict, "this device has an unresolved rotation conflict");
                // NotNewer: the rotation step already delivered it (as an era registry) or something newer, or of two with one number this
                // device's own stands.
                if (decision is not (RegistryDecision.Accepted or RegistryDecision.NotNewer)) return Fail(HandshakeFailure.RegistryRejected, decision.ToString());
                knows.Holds(RegistryRef.Of(SwarmRegistry.FromWire(newest)));
                knows.Line(steps.Append(newest).Select(w => RegistryRef.Of(SwarmRegistry.FromWire(w))));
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
            if (BeforeProof != null) await BeforeProof();
            channel.Send(new SwarmFrame(SwarmFrameType.Proof, proof).ToBytes());

            frame = await NextAsync(channel, ct);
            if (frame.Type == SwarmFrameType.Reject) return Rejected(frame);
            if (frame.Type != SwarmFrameType.Proof) return Fail(HandshakeFailure.UnexpectedFrame, $"expected Proof, got {frame.Type}");
            // The peer signed with ITS local first; from here that is our remote.
            var expected = HandshakeTranscript.ProofInput(transcript, fps.Remote, fps.Local);
            if (!await SwarmKey.VerifyAsync(_crypto, peer.DevicePublicKey, expected, frame.Body))
                return Fail(HandshakeFailure.BadProof, "the proof does not verify for this connection");

            // 5. Both can hold the same registry and this side not know what it follows (RegistryVerifier.RegistryForked): the peer may.
            await _verifier.LearnHistoryAsync(peerHistory);

            if (channel is RtcSwarmControlChannel connection) connection.PeerKnows = knows;
            return new SwarmHandshakeResult(HandshakeFailure.None, "authenticated", peer.DevicePublicKey, member.Role) { PeerVersion = peer.Version };
        }

        private static async Task<SwarmFrame> NextAsync(ISwarmControlChannel channel, CancellationToken ct) =>
            SwarmFrame.Parse(await channel.ReceiveAsync(ct));

        private static SwarmHandshakeResult Fail(HandshakeFailure failure, string detail) => new(failure, detail, null, null);

        /// <summary>A Reject from the peer. One refusing THIS side's version is typed, so an app can say "this device needs an update" (Lore).</summary>
        private static SwarmHandshakeResult Rejected(SwarmFrame frame)
        {
            var reason = HandshakeTranscript.ReadReject(frame.Body);
            return reason == nameof(HandshakeFailure.VersionTooOld)
                ? Fail(HandshakeFailure.LocalVersionTooOld, "the peer refused this device's handshake version: this device needs an update")
                : Fail(HandshakeFailure.PeerRejected, reason);
        }

        // Returns what was sent, ending in the current registry.
        private List<RegistryRef> SendRegistry(ISwarmControlChannel channel, bool withProof)
        {
            var path = _verifier.ProofPath; // ends in the current registry
            if (!withProof) { channel.Send(new SwarmFrame(SwarmFrameType.Registry, path[^1].ToWire()).ToBytes()); return new() { RegistryRef.Of(path[^1]) }; }
            for (int i = 0; i < path.Count; i++)
                channel.Send(new SwarmFrame(SwarmFrameType.Registry, new CanonicalWriter().Bool(i < path.Count - 1).Bytes(path[i].ToWire()).ToArray()).ToBytes());
            return path.Select(RegistryRef.Of).ToList();
        }

        private static byte[] RotationsBody(IReadOnlyList<RegistryVerifier.ChainLink> links, bool withProof, IReadOnlyList<RegistryRef> history)
        {
            var w = new CanonicalWriter().Tag(HandshakeTags.Rotations).Chain(links, withProof);
            return (withProof ? w.History(history) : w).ToArray();
        }

        /// <summary>Applies the peer's rotation chain in order, each era registry first when this device lacks it. Null when all is well.</summary>
        private async Task<(SwarmHandshakeResult? Failure, IReadOnlyList<RegistryRef> History)> ApplyRotationsAsync(byte[] body, bool withProof, PeerKnowledge knows)
        {
            var r = new CanonicalReader(body).ExpectTag(HandshakeTags.Rotations);
            var links = r.Chain(withProof);
            IReadOnlyList<RegistryRef> history = withProof ? r.History() : Array.Empty<RegistryRef>();
            r.End();
            knows.Rotations(links.Select(l => l.Rotation));
            knows.Line(history);
            return (await ApplyLinksAsync(links, history), history);
        }

        private async Task<SwarmHandshakeResult?> ApplyLinksAsync(List<RotationLinkWire> links, IReadOnlyList<RegistryRef> peerHistory)
        {
            if (links.Count > 64) return Fail(HandshakeFailure.Malformed, $"rotation chain of {links.Count} links");
            // A device pinned after a takeover takes the part of the chain that leads to its pin as history (Lore).
            var history = await _verifier.AcceptHistoryAsync(links);
            foreach (var (rotationWire, eraWire, eraProof) in links.Skip(history))
            {
                if (eraWire.Length > 0)
                {
                    // The registry that authorised the rotation, when this device's is older. Its own outcome does not matter here:
                    // the rotation's verdict below decides (an unacceptable era registry leaves the rotation unauthorised).
                    var era = SwarmRegistry.FromWire(eraWire);
                    if (_verifier.Current == null || _verifier.Current.Seq < era.Seq)
                    {
                        var eraDecision = await _verifier.AcceptAsync(eraWire, eraProof, RegistryExchange.UpTo(peerHistory, era.Seq));
                        if (eraDecision == RegistryDecision.Conflicted) return Fail(HandshakeFailure.RotationConflict, "this device has an unresolved rotation conflict");
                    }
                }
                var decision = await _verifier.AcceptRootRotationAsync(rotationWire, eraWire, eraProof);
                switch (decision)
                {
                    case RegistryDecision.Accepted:
                    case RegistryDecision.NotNewer:
                        continue;
                    case RegistryDecision.Conflict:
                    case RegistryDecision.Conflicted:
                        return Fail(HandshakeFailure.RotationConflict, "the peer's root rotation chain forks from this device's");
                    default:
                        return Fail(HandshakeFailure.RotationRejected, decision.ToString());
                }
            }
            return null;
        }
    }
}
