using System.Buffers.Binary;
using System.Security.Cryptography;
using SpawnDev.RTC;
using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.SpawnJS.Cryptography;

namespace SpawnDev.Swarm.Pairing
{
    /// <summary>
    /// What the owner device shows as a QR code. Scanning it is the out-of-band trust channel: the new device pins
    /// <see cref="RootOwnerPublicKey"/> from it, and the single-use <see cref="Token"/> gates who may ask to enroll.
    /// </summary>
    public sealed record PairingInvite(byte[] HiveId, byte[] RootOwnerPublicKey, byte[] Token, long ExpiresAtUnixMs)
    {
        /// <summary>Extension tag of <see cref="TrackerUrl"/> (UTF-8).</summary>
        public const ushort TrackerUrlTag = 1;

        /// <summary>The longest <see cref="TrackerUrl"/>, in UTF-8 bytes, so the invite stays a small QR code.</summary>
        public const int MaxTrackerUrlBytes = 256;

        /// <summary>
        /// Where the two devices meet for pairing (a WebTorrent-protocol tracker, e.g. <c>wss://host/announce</c>), or null
        /// when the app connects them itself. With it, <see cref="PairingHost.ListenAsync"/> and
        /// <see cref="PairingGuest.JoinViaTrackerAsync"/> meet in a room derived from <see cref="Token"/>. Carried as an
        /// extension, so an invite without it encodes exactly as before 0.2.9.
        /// </summary>
        public string? TrackerUrl { get; init; }

        /// <summary>The canonical bytes to encode in the QR code.</summary>
        public byte[] ToBytes()
        {
            var w = new CanonicalWriter().Tag(PairingTags.Invite).Bytes(HiveId).Bytes(RootOwnerPublicKey).Bytes(Token).I64(ExpiresAtUnixMs);
            if (TrackerUrl != null)
            {
                var url = System.Text.Encoding.UTF8.GetBytes(TrackerUrl);
                if (url.Length > MaxTrackerUrlBytes) throw new InvalidOperationException($"The tracker URL is {url.Length} bytes; the limit is {MaxTrackerUrlBytes}.");
                w.Extensions(new[] { new CanonicalExtension(TrackerUrlTag, url) });
            }
            return w.ToArray();
        }

        /// <summary>Decodes a scanned invite. Unknown extension tags are skipped.</summary>
        public static PairingInvite FromBytes(byte[] bytes)
        {
            var r = new CanonicalReader(bytes, maxLength: 1024).ExpectTag(PairingTags.Invite);
            var invite = new PairingInvite(r.Bytes(), r.Bytes(), r.Bytes(), r.I64());
            if (!r.AtEnd)
            {
                foreach (var ext in r.Extensions(maxCount: 8, maxBytes: 512))
                {
                    if (ext.Tag != TrackerUrlTag) continue;
                    if (ext.Value.Length > MaxTrackerUrlBytes) throw new CanonicalFormatException("The invite's tracker URL is too long.");
                    try { invite = invite with { TrackerUrl = new System.Text.UTF8Encoding(false, true).GetString(ext.Value.Span) }; }
                    catch (System.Text.DecoderFallbackException) { throw new CanonicalFormatException("The invite's tracker URL is not valid UTF-8."); }
                }
            }
            r.End();
            if (invite.HiveId.Length != 32 || invite.RootOwnerPublicKey.Length != 32 || invite.Token.Length != 32) throw new CanonicalFormatException("Invite field sizes are wrong.");
            return invite;
        }
    }

    /// <summary>Why pairing ended.</summary>
    public enum PairingOutcome
    {
        /// <summary>Enrolled.</summary>
        Enrolled,
        /// <summary>The token was already used (every attempt burns it, successful or not).</summary>
        TokenUsed,
        /// <summary>The token has expired.</summary>
        TokenExpired,
        /// <summary>The token proof does not verify: the peer does not hold the token, or the connection is relayed (the proof binds both DTLS fingerprints).</summary>
        BadTokenProof,
        /// <summary>The revealed nonce does not match the commitment the new device sent first.</summary>
        CommitMismatch,
        /// <summary>The owner did not confirm the short authentication string.</summary>
        Declined,
        /// <summary>The registry the owner sent did not verify against the pinned root, or does not list the new device.</summary>
        RegistryRejected,
        /// <summary>A frame was malformed or out of order.</summary>
        ProtocolError,
        /// <summary>The peer rejected the pairing.</summary>
        PeerRejected,
        /// <summary>The connection has no verified DTLS fingerprints.</summary>
        NoFingerprints,
        /// <summary>The pairing did not finish in time.</summary>
        Timeout,
        /// <summary>The channel closed.</summary>
        ChannelClosed,
    }

    /// <summary>What the owner device is asked to confirm: the 6-digit code it shows must match the one on the new device.</summary>
    public sealed record PairingPrompt(string ShortCode, string Label, byte[] DevicePublicKey);

    /// <summary>The result of a pairing attempt on either side.</summary>
    public sealed record PairingResult(PairingOutcome Outcome, string Detail, byte[]? DevicePublicKey, string? ShortCode)
    {
        /// <summary>True when the device was enrolled.</summary>
        public bool Succeeded => Outcome == PairingOutcome.Enrolled;
    }

    /// <summary>Domain tags and frame types used by pairing.</summary>
    public static class PairingTags
    {
        /// <summary>The QR invite.</summary>
        public const string Invite = "SpawnDev.Swarm/v1/invite";
        /// <summary>The token proof input.</summary>
        public const string TokenProof = "SpawnDev.Swarm/v1/pair-token";
        /// <summary>The commitment to the new device's nonce.</summary>
        public const string Commit = "SpawnDev.Swarm/v1/sas-commit";
        /// <summary>The short authentication string input.</summary>
        public const string Sas = "SpawnDev.Swarm/v1/sas";
        /// <summary>EnrollRequest frame body.</summary>
        public const string EnrollRequest = "SpawnDev.Swarm/v1/enroll-request";
        /// <summary>PairNonce frame body.</summary>
        public const string PairNonce = "SpawnDev.Swarm/v1/pair-nonce";

        /// <summary>Frame: the new device's request (device key, label, token proof, commitment).</summary>
        public const byte FrameEnrollRequest = 16;
        /// <summary>Frame: the owner device's nonce and key, sent only after the commitment arrived.</summary>
        public const byte FramePairNonce = 17;
        /// <summary>Frame: the new device reveals its nonce.</summary>
        public const byte FrameReveal = 18;
        /// <summary>Frame: the signed registry that enrolls the new device.</summary>
        public const byte FrameEnrolled = 19;
        /// <summary>Frame: the sender stops; the body is a reason.</summary>
        public const byte FrameReject = 20;
        /// <summary>
        /// Frame: a registry that proves the one in <see cref="FrameEnrolled"/>, sent before it, oldest first
        /// (<see cref="RegistryVerifier.CurrentProof"/>). Only sent when a co-owner signed that one: the new device pins the root from the
        /// invite, so a co-owner's registry says nothing to it without these. (A device before 0.3.17 fails on either.)
        /// </summary>
        public const byte FrameRegistryProof = 21;
    }

    /// <summary>
    /// The pairing computations, identical on both sides. Each side passes the DTLS fingerprints as IT sees them, ordered
    /// as the new device sees them, so both compute the same bytes.
    /// </summary>
    public static class PairingMath
    {
        /// <summary>HMAC-SHA256 with the invite token over the new device's key, label and both fingerprints.</summary>
        public static byte[] TokenProof(byte[] token, byte[] devicePub, string label, RTCCertificateFingerprint fpNew, RTCCertificateFingerprint fpOwner) =>
            HMACSHA256.HashData(token, new CanonicalWriter().Tag(PairingTags.TokenProof).Bytes(devicePub).String(label)
                .String(fpNew.Algorithm).String(fpNew.Hex).String(fpOwner.Algorithm).String(fpOwner.Hex).ToArray());

        /// <summary>The new device's commitment: SHA-256 over its nonce, its fingerprint and its key.</summary>
        public static Task<byte[]> CommitAsync(IPortableCrypto crypto, byte[] nonceNew, RTCCertificateFingerprint fpNew, byte[] devicePub) =>
            crypto.Digest("SHA-256", new CanonicalWriter().Tag(PairingTags.Commit).Bytes(nonceNew).String(fpNew.Algorithm).String(fpNew.Hex).Bytes(devicePub).ToArray());

        /// <summary>
        /// The 6-digit short authentication string: the first 4 bytes of SHA-256 over both nonces, both fingerprints and both
        /// keys, modulo one million.
        /// </summary>
        public static async Task<string> ShortCodeAsync(IPortableCrypto crypto, byte[] nonceNew, byte[] nonceOwner,
            RTCCertificateFingerprint fpNew, RTCCertificateFingerprint fpOwner, byte[] pubNew, byte[] pubOwner)
        {
            var h = await crypto.Digest("SHA-256", new CanonicalWriter().Tag(PairingTags.Sas).Bytes(nonceNew).Bytes(nonceOwner)
                .String(fpNew.Algorithm).String(fpNew.Hex).String(fpOwner.Algorithm).String(fpOwner.Hex).Bytes(pubNew).Bytes(pubOwner).ToArray());
            return (BinaryPrimitives.ReadUInt32BigEndian(h) % 1_000_000u).ToString("D6");
        }

        internal static byte[] Frame(byte type, byte[] body)
        {
            var f = new byte[body.Length + 1];
            f[0] = type;
            body.CopyTo(f, 1);
            return f;
        }
    }

    /// <summary>
    /// The owner device's side of pairing (PLAN-Swarm.md, "Pairing"). It issues single-use invites, and for each attempt:
    /// burns the token, checks the token proof (which binds this connection's DTLS fingerprints, so a relay fails), sends
    /// its nonce only AFTER the new device committed to its own, checks the reveal against the commitment, shows the 6-digit
    /// code for the owner to compare, and on confirmation signs a new registry that adds the device.
    /// </summary>
    public sealed class PairingHost
    {
        private readonly IPortableCrypto _crypto;
        private readonly SwarmKey _ownerKey;
        private readonly RegistryVerifier _verifier;
        private readonly Dictionary<string, (long ExpiresAt, bool Used, SwarmRole Role, bool CoOwner)> _tokens = new();

        /// <summary>How long one pairing attempt may take, owner confirmation included.</summary>
        public TimeSpan Timeout { get; init; } = TimeSpan.FromMinutes(2);

        /// <summary>
        /// Creates the host. <paramref name="ownerKey"/> must be an owner the verifier's current registry accepts as a signer.
        /// The owner's device key is the owner key here (the owner device is enrolled as an owner).
        /// </summary>
        public PairingHost(IPortableCrypto crypto, SwarmKey ownerKey, RegistryVerifier verifier)
        {
            if (!ownerKey.CanSign) throw new ArgumentException("The owner key must hold its private key.", nameof(ownerKey));
            _crypto = crypto;
            _ownerKey = ownerKey;
            _verifier = verifier;
        }

        private const string CannotIntroduce = "This device cannot let a new one in now: its key may not sign the hive's current registry, or the hive's root has just changed and the new root has not signed a registry yet.";

        /// <summary>
        /// Issues a single-use invite valid for <paramref name="validFor"/>. Pass <paramref name="trackerUrl"/> so the new device
        /// can find this one (<see cref="ListenAsync"/>, <see cref="PairingGuest.JoinViaTrackerAsync"/>). The device it enrolls gets
        /// <paramref name="role"/> (default Worker), and with <paramref name="coOwner"/> its key is also listed in the registry's
        /// owners, so it can sign registries and take over if the root is lost (Lore: after a takeover a hive whose only
        /// Coordinator was the lost device had nobody to hold the lease). Both are chosen HERE, by the owner; the invite does not
        /// carry them and the new device cannot ask for more.
        /// </summary>
        /// <exception cref="InvalidOperationException">This owner cannot bring in a new device now
        /// (<see cref="RegistryVerifier.CanIntroduceDevices"/>): its key may not sign the current registry, or the root has just changed and
        /// the new root has not signed one yet.</exception>
        public PairingInvite CreateInvite(TimeSpan validFor, string? trackerUrl = null, SwarmRole role = SwarmRole.Worker, bool coOwner = false)
        {
            if (!Enum.IsDefined(role)) throw new ArgumentOutOfRangeException(nameof(role));
            if (_verifier.Current != null && !_verifier.CanIntroduceDevices(_ownerKey.PublicKey)) throw new InvalidOperationException(CannotIntroduce);
            var token = RandomNumberGenerator.GetBytes(32);
            var expires = DateTimeOffset.UtcNow.Add(validFor).ToUnixTimeMilliseconds();
            lock (_tokens) _tokens[Convert.ToHexString(token)] = (expires, false, role, coOwner);
            return new PairingInvite(_verifier.HiveId, _verifier.PinnedRoot, token, expires) { TrackerUrl = trackerUrl };
        }

        /// <summary>
        /// Waits on the invite's tracker for the device that scanned <paramref name="invite"/> (until the invite expires), then
        /// runs <see cref="AcceptAsync"/> with it. Call it before showing the QR code. The devices meet in a room derived from the
        /// invite's secret token, so the tracker learns nothing about the hive; only the new device makes an offer, so both sides
        /// pair on the same connection. The connection is closed when pairing ends, once the new device has read the outcome (a few
        /// seconds at most): when it answers that it could not use its enrollment, the result is
        /// <see cref="PairingOutcome.PeerRejected"/>. With <paramref name="useTrackerTurn"/>, the
        /// connection also gets the tracker's TURN credentials (see <see cref="Transport.SwarmConnector.UseTrackerTurn"/>); pairing
        /// goes ahead without them when the tracker has none.
        /// </summary>
        public async Task<PairingResult> ListenAsync(PairingInvite invite, Func<PairingPrompt, Task<bool>> confirm, RTCPeerConnectionConfig? config = null,
            Action<System.Net.WebSockets.ClientWebSocketOptions>? configureSocket = null, CancellationToken cancellationToken = default, bool useTrackerTurn = false)
        {
            if (invite.TrackerUrl is not string url) throw new ArgumentException("The invite has no tracker URL.", nameof(invite));
            var wait = DateTimeOffset.FromUnixTimeMilliseconds(invite.ExpiresAtUnixMs) - DateTimeOffset.UtcNow;
            if (wait <= TimeSpan.Zero) return new(PairingOutcome.TokenExpired, "the invite has expired", null, null);
            await using var meeting = await PairingRendezvous.MeetAsync(_crypto, url, invite.Token, makeOffer: false, wait, config, configureSocket, cancellationToken, useTrackerTurn);
            if (meeting.Channel == null) return new(PairingOutcome.Timeout, $"no device joined before the invite expired ({meeting.Diagnostics})", null, null);
            var result = await AcceptAsync(meeting.Channel, confirm, cancellationToken);
            // Leaving this method closes the connection, and that discards what the new device has not received (see
            // RtcSwarmControlChannel.Close). So it goes first. Not cancellable: the device is in the registry by now, and this ends by itself.
            if (!result.Succeeded) { await meeting.Channel.Closed; return result; }
            using var stop = new CancellationTokenSource();
            var answer = meeting.Channel.ReceiveAsync(stop.Token).AsTask();
            var heard = await meeting.Channel.WaitForPeerAsync(answer);
            stop.Cancel();
            byte[] last;
            try { last = await answer; }
            catch (Exception ex) when (ex is InvalidOperationException or OperationCanceledException)
            {
                // Closed without a word: the new device has read it (every version closes then).
                return heard ? result : result with { Detail = "enrolled, but the new device did not confirm: it may not have received its enrollment" };
            }
            if (last.Length > 0 && last[0] == PairingTags.FrameReject)
                return result with { Outcome = PairingOutcome.PeerRejected, Detail = $"the new device is in the registry, but could not use its enrollment: {HandshakeTranscript.ReadReject(last[1..])}" };
            return result;
        }

        /// <summary>
        /// Runs one pairing attempt on <paramref name="channel"/>. <paramref name="confirm"/> shows the owner the 6-digit code
        /// and returns true only when the owner confirms it matches the code on the new device. When the device is enrolled the
        /// channel stays open and is the caller's: closing it at once can discard the enrollment on its way to the new device, so let
        /// that side close first. On any other outcome the channel is closed.
        /// </summary>
        public async Task<PairingResult> AcceptAsync(ISwarmControlChannel channel, Func<PairingPrompt, Task<bool>> confirm, CancellationToken cancellationToken = default)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(Timeout);
            PairingResult result;
            try { result = await AcceptCoreAsync(channel, confirm, timeout.Token); }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { result = new(PairingOutcome.Timeout, "no completion in time", null, null); }
            catch (InvalidOperationException ex) { result = new(PairingOutcome.ChannelClosed, ex.Message, null, null); }
            catch (CanonicalFormatException ex) { result = new(PairingOutcome.ProtocolError, ex.Message, null, null); }
            if (!result.Succeeded)
            {
                if (result.Outcome is not (PairingOutcome.ChannelClosed or PairingOutcome.PeerRejected))
                {
                    try { channel.Send(PairingMath.Frame(PairingTags.FrameReject, HandshakeTranscript.RejectBody(result.Outcome.ToString()))); } catch { }
                }
                channel.Close();
            }
            return result;
        }

        private async Task<PairingResult> AcceptCoreAsync(ISwarmControlChannel channel, Func<PairingPrompt, Task<bool>> confirm, CancellationToken ct)
        {
            var raw = await channel.ReceiveAsync(ct);
            if (raw.Length < 1 || raw[0] != PairingTags.FrameEnrollRequest) return new(PairingOutcome.ProtocolError, "expected EnrollRequest", null, null);
            var r = new CanonicalReader(raw.AsMemory(1), maxLength: 1024).ExpectTag(PairingTags.EnrollRequest);
            var devicePub = r.Bytes(); var label = r.String(); var tokenHash = r.Bytes(); var tokenProof = r.Bytes(); var commit = r.Bytes();
            r.End();
            if (devicePub.Length != 32 || tokenHash.Length != 32 || commit.Length != 32) return new(PairingOutcome.ProtocolError, "bad field sizes", null, null);

            // Find the token by its hash and BURN it before anything else: a token is consumed on first use, success or not.
            string? tokenKey = null; byte[]? token = null;
            SwarmRole role; bool coOwner;
            lock (_tokens)
            {
                foreach (var (key, state) in _tokens)
                {
                    var t = Convert.FromHexString(key);
                    if (SHA256.HashData(t).AsSpan().SequenceEqual(tokenHash)) { tokenKey = key; token = t; break; }
                }
                if (tokenKey == null) return new(PairingOutcome.BadTokenProof, "unknown token", devicePub, null);
                var st = _tokens[tokenKey];
                if (st.Used) return new(PairingOutcome.TokenUsed, "token already used", devicePub, null);
                _tokens[tokenKey] = (st.ExpiresAt, true, st.Role, st.CoOwner);
                role = st.Role; coOwner = st.CoOwner;
                if (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() > st.ExpiresAt) return new(PairingOutcome.TokenExpired, "token expired", devicePub, null);
            }

            var fps = await channel.GetVerifiedFingerprintsAsync();
            if (fps == null) return new(PairingOutcome.NoFingerprints, "DTLS has not completed", devicePub, null);
            // The new device computed the proof with ITS fingerprint first; from here that is our remote.
            var expectedProof = PairingMath.TokenProof(token!, devicePub, label, fps.Remote, fps.Local);
            if (!CryptographicOperations.FixedTimeEquals(expectedProof, tokenProof)) return new(PairingOutcome.BadTokenProof, "token proof does not verify for this connection", devicePub, null);

            // Commit-before-reveal: our nonce goes out only now, after the commitment is held.
            var nonceOwner = RandomNumberGenerator.GetBytes(32);
            channel.Send(PairingMath.Frame(PairingTags.FramePairNonce, new CanonicalWriter().Tag(PairingTags.PairNonce).Bytes(nonceOwner).Bytes(_ownerKey.PublicKey).ToArray()));

            raw = await channel.ReceiveAsync(ct);
            if (raw.Length < 1) return new(PairingOutcome.ProtocolError, "empty frame", devicePub, null);
            if (raw[0] == PairingTags.FrameReject) return new(PairingOutcome.PeerRejected, HandshakeTranscript.ReadReject(raw[1..]), devicePub, null);
            if (raw[0] != PairingTags.FrameReveal || raw.Length != 33) return new(PairingOutcome.ProtocolError, "expected a 32-byte Reveal", devicePub, null);
            var nonceNew = raw[1..];
            var recomputed = await PairingMath.CommitAsync(_crypto, nonceNew, fps.Remote, devicePub);
            if (!CryptographicOperations.FixedTimeEquals(recomputed, commit)) return new(PairingOutcome.CommitMismatch, "the reveal does not match the commitment", devicePub, null);

            var code = await PairingMath.ShortCodeAsync(_crypto, nonceNew, nonceOwner, fps.Remote, fps.Local, devicePub, _ownerKey.PublicKey);
            // Known before the owner compares codes, not after.
            if (_verifier.Current != null && !_verifier.CanIntroduceDevices(_ownerKey.PublicKey)) return new(PairingOutcome.RegistryRejected, CannotIntroduce, devicePub, code);
            if (!await confirm(new PairingPrompt(code, label, devicePub))) return new(PairingOutcome.Declined, "the owner did not confirm the code", devicePub, code);

            var current = _verifier.Current ?? throw new InvalidOperationException("The owner device has no verified registry.");
            var members = current.Members.Where(m => !m.DevicePublicKey.AsSpan().SequenceEqual(devicePub)).ToList();
            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            members.Add(new SwarmMember(devicePub, role, 10, label, now));
            var owners = current.Owners.ToList();
            if (coOwner && !owners.Any(o => o.OwnerPublicKey.AsSpan().SequenceEqual(devicePub))) owners.Add(new SwarmOwner(devicePub, label, now));
            var next = await SwarmRegistry.CreateSignedAsync(_ownerKey, current.HiveId, current.Seq + 1, members, owners, current.Revocations);
            var decision = await _verifier.AcceptAsync(next.ToWire());
            if (decision != RegistryDecision.Accepted) return new(PairingOutcome.RegistryRejected, $"own registry update rejected: {decision}", devicePub, code);
            // What a device that only knows the root needs to check it, then the registry itself.
            var path = _verifier.ProofPath;
            if (!path[^1].HasRole(devicePub, SwarmRole.Worker))
                return new(PairingOutcome.RegistryRejected, "another owner changed the hive at the same moment and its registry does not list the new device: pair again", devicePub, code);
            foreach (var proof in path.Take(path.Count - 1)) channel.Send(PairingMath.Frame(PairingTags.FrameRegistryProof, proof.ToWire()));
            channel.Send(PairingMath.Frame(PairingTags.FrameEnrolled, path[^1].ToWire()));
            return new(PairingOutcome.Enrolled, "enrolled", devicePub, code);
        }
    }

    /// <summary>The new device's side of pairing.</summary>
    public static class PairingGuest
    {
        /// <summary>How far the new device's clock may run ahead of the owner's before an invite counts as expired here (30 s).</summary>
        public static TimeSpan InviteClockSkew { get; } = TimeSpan.FromSeconds(30);

        /// <summary>
        /// Enrolls this device using a scanned <paramref name="invite"/> that carries a <see cref="PairingInvite.TrackerUrl"/>:
        /// finds the owner device there (<see cref="PairingHost.ListenAsync"/>), then runs <see cref="JoinAsync"/> on that
        /// connection. <paramref name="timeout"/> (default 2 minutes) covers finding the owner and pairing. With
        /// <paramref name="useTrackerTurn"/>, the connection also gets the tracker's TURN credentials (none: it goes ahead without).
        /// The owner stops listening when the invite expires, so an invite already past <see cref="PairingInvite.ExpiresAtUnixMs"/>
        /// (plus <see cref="InviteClockSkew"/> for the two devices' clocks) fails at once with <see cref="PairingOutcome.TokenExpired"/>,
        /// and the search for the owner never runs past that point (Lore, 2026-12-07: an expired invite sat silent for the whole timeout).
        /// </summary>
        public static async Task<(PairingResult Result, RegistryVerifier? Verifier)> JoinViaTrackerAsync(IPortableCrypto crypto, PairingInvite invite, SwarmKey deviceKey, string label,
            Action<string>? showCode = null, RTCPeerConnectionConfig? config = null, Action<System.Net.WebSockets.ClientWebSocketOptions>? configureSocket = null,
            TimeSpan? timeout = null, CancellationToken cancellationToken = default, bool useTrackerTurn = false)
        {
            if (invite.TrackerUrl is not string url) throw new ArgumentException("The invite has no tracker URL.", nameof(invite));
            var total = timeout ?? TimeSpan.FromMinutes(2);
            var expires = DateTimeOffset.FromUnixTimeMilliseconds(invite.ExpiresAtUnixMs);
            var untilExpiry = expires + InviteClockSkew - DateTimeOffset.UtcNow;
            if (untilExpiry <= TimeSpan.Zero)
                return (new(PairingOutcome.TokenExpired, $"the invite expired at {expires.UtcDateTime:HH:mm:ss} UTC: ask the owner for a new one", null, null), null);
            var limitedByExpiry = untilExpiry < total;
            if (limitedByExpiry) total = untilExpiry;
            var started = System.Diagnostics.Stopwatch.StartNew();
            await using var meeting = await PairingRendezvous.MeetAsync(crypto, url, invite.Token, makeOffer: true, total, config, configureSocket, cancellationToken, useTrackerTurn);
            if (meeting.Channel == null)
                return (limitedByExpiry
                    ? new(PairingOutcome.TokenExpired, $"the invite expired at {expires.UtcDateTime:HH:mm:ss} UTC before the owner device was found: ask the owner for a new one ({meeting.Diagnostics})", null, null)
                    : new(PairingOutcome.Timeout, $"the owner device was not found on the tracker ({meeting.Diagnostics})", null, null), null);
            var left = total - started.Elapsed;
            if (left <= TimeSpan.Zero) left = TimeSpan.FromSeconds(1);
            var joined = await JoinAsync(crypto, invite, deviceKey, label, meeting.Channel, showCode, left, cancellationToken);
            if (!joined.Result.Succeeded) await meeting.Channel.Closed; // the owner has the reason first
            return joined;
        }

        /// <summary>
        /// Enrolls this device using a scanned <paramref name="invite"/>. <paramref name="showCode"/> displays the 6-digit code
        /// for the user to compare with the owner device. On success the returned verifier is pinned to the invite's root and
        /// holds the registry that lists this device: keep its <see cref="RegistryVerifier.ExportTrustState"/> for the next start (the
        /// registry alone cannot be verified again when a co-owner signed it), and close the channel, which tells the owner's side
        /// that the enrollment arrived. On any other outcome the owner is told why and the channel is closed.
        /// </summary>
        public static async Task<(PairingResult Result, RegistryVerifier? Verifier)> JoinAsync(IPortableCrypto crypto, PairingInvite invite, SwarmKey deviceKey, string label,
            ISwarmControlChannel channel, Action<string>? showCode = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
        {
            var joined = await JoinCoreAsync(crypto, invite, deviceKey, label, channel, showCode, timeout, cancellationToken);
            var outcome = joined.Result.Outcome;
            if (outcome != PairingOutcome.Enrolled)
            {
                if (outcome is not (PairingOutcome.ChannelClosed or PairingOutcome.PeerRejected))
                {
                    try { channel.Send(PairingMath.Frame(PairingTags.FrameReject, HandshakeTranscript.RejectBody(outcome.ToString()))); } catch { }
                }
                channel.Close();
            }
            return joined;
        }

        private static async Task<(PairingResult Result, RegistryVerifier? Verifier)> JoinCoreAsync(IPortableCrypto crypto, PairingInvite invite, SwarmKey deviceKey, string label,
            ISwarmControlChannel channel, Action<string>? showCode, TimeSpan? timeout, CancellationToken cancellationToken)
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(timeout ?? TimeSpan.FromMinutes(2));
            try
            {
                var fps = await channel.GetVerifiedFingerprintsAsync();
                if (fps == null) return (new(PairingOutcome.NoFingerprints, "DTLS has not completed", null, null), null);
                var nonceNew = RandomNumberGenerator.GetBytes(32);
                var commit = await PairingMath.CommitAsync(crypto, nonceNew, fps.Local, deviceKey.PublicKey);
                var proof = PairingMath.TokenProof(invite.Token, deviceKey.PublicKey, label, fps.Local, fps.Remote);
                channel.Send(PairingMath.Frame(PairingTags.FrameEnrollRequest, new CanonicalWriter().Tag(PairingTags.EnrollRequest)
                    .Bytes(deviceKey.PublicKey).String(label).Bytes(SHA256.HashData(invite.Token)).Bytes(proof).Bytes(commit).ToArray()));

                var raw = await channel.ReceiveAsync(cts.Token);
                if (raw.Length > 0 && raw[0] == PairingTags.FrameReject) return (new(PairingOutcome.PeerRejected, HandshakeTranscript.ReadReject(raw[1..]), null, null), null);
                if (raw.Length < 1 || raw[0] != PairingTags.FramePairNonce) return (new(PairingOutcome.ProtocolError, "expected PairNonce", null, null), null);
                var r = new CanonicalReader(raw.AsMemory(1), maxLength: 256).ExpectTag(PairingTags.PairNonce);
                var nonceOwner = r.Bytes(); var ownerPub = r.Bytes(); r.End();

                channel.Send(PairingMath.Frame(PairingTags.FrameReveal, nonceNew));
                var code = await PairingMath.ShortCodeAsync(crypto, nonceNew, nonceOwner, fps.Local, fps.Remote, deviceKey.PublicKey, ownerPub);
                showCode?.Invoke(code);

                raw = await channel.ReceiveAsync(cts.Token);
                var steps = new List<byte[]>();
                while (raw.Length > 0 && raw[0] == PairingTags.FrameRegistryProof && steps.Count < RegistryVerifier.MaxProofLength)
                {
                    steps.Add(raw[1..]);
                    raw = await channel.ReceiveAsync(cts.Token);
                }
                if (raw.Length > 0 && raw[0] == PairingTags.FrameReject) return (new(PairingOutcome.PeerRejected, HandshakeTranscript.ReadReject(raw[1..]), null, code), null);
                if (raw.Length < 1 || raw[0] != PairingTags.FrameEnrolled) return (new(PairingOutcome.ProtocolError, "expected Enrolled", null, code), null);
                // Verify against the root pinned FROM THE INVITE, never against anything the connection supplies.
                var verifier = new RegistryVerifier(crypto, invite.HiveId, invite.RootOwnerPublicKey);
                var decision = await verifier.AcceptAsync(raw[1..], steps);
                if (decision != RegistryDecision.Accepted) return (new(PairingOutcome.RegistryRejected, decision.ToString(), null, code), null);
                if (!verifier.Current!.HasRole(deviceKey.PublicKey, SwarmRole.Worker)) return (new(PairingOutcome.RegistryRejected, "the registry does not list this device", null, code), null);
                return (new(PairingOutcome.Enrolled, "enrolled", deviceKey.PublicKey, code), verifier);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { return (new(PairingOutcome.Timeout, "no completion in time", null, null), null); }
            catch (InvalidOperationException ex) { return (new(PairingOutcome.ChannelClosed, ex.Message, null, null), null); }
            catch (CanonicalFormatException ex) { return (new(PairingOutcome.ProtocolError, ex.Message, null, null), null); }
        }
    }
}
