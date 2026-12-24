using System.Diagnostics;
using System.Security.Cryptography;
using SpawnDev.RTC;
using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>
    /// The handshake over REAL RTC connections (two peer connections in this process, a real DTLS handshake, a real
    /// swarm-ctl data channel), on both lanes: browser RTCPeerConnection and the desktop SIPSorcery fork.
    /// </summary>
    public abstract partial class SwarmTestBase
    {
        private sealed class Link : IDisposable
        {
            public required IRTCPeerConnection PcA { get; init; }
            public required IRTCPeerConnection PcB { get; init; }
            public required RtcSwarmControlChannel A { get; init; }
            public required RtcSwarmControlChannel B { get; init; }
            public void Dispose()
            {
                A.Dispose(); B.Dispose();
                try { PcA.Close(); } catch { }
                try { PcB.Close(); } catch { }
                PcA.Dispose(); PcB.Dispose();
            }
        }

        /// <summary>Connects two peer connections in this process and opens a swarm-ctl data channel between them.</summary>
        private static async Task<Link> ConnectAsync()
        {
            var pcA = RTCPeerConnectionFactory.Create(new RTCPeerConnectionConfig());
            var pcB = RTCPeerConnectionFactory.Create(new RTCPeerConnectionConfig());
            pcA.OnIceCandidate += c => { if (c != null) _ = pcB.AddIceCandidate(c); };
            pcB.OnIceCandidate += c => { if (c != null) _ = pcA.AddIceCandidate(c); };
            var dcB = new TaskCompletionSource<IRTCDataChannel>(TaskCreationOptions.RunContinuationsAsynchronously);
            pcB.OnDataChannel += ch =>
            {
                if (ch.ReadyState == "open") dcB.TrySetResult(ch);
                else ch.OnOpen += () => dcB.TrySetResult(ch);
            };
            var dcA = pcA.CreateDataChannel(RtcSwarmControlChannel.Label);
            var aOpen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            dcA.OnOpen += () => aOpen.TrySetResult();
            var offer = await pcA.CreateOffer();
            await pcA.SetLocalDescription(offer);
            await pcB.SetRemoteDescription(offer);
            var answer = await pcB.CreateAnswer();
            await pcB.SetLocalDescription(answer);
            await pcA.SetRemoteDescription(answer);
            if (dcA.ReadyState == "open") aOpen.TrySetResult();
            var both = Task.WhenAll(aOpen.Task, dcB.Task);
            if (await Task.WhenAny(both, Task.Delay(20000)) != both)
            {
                static string D(string n, IRTCPeerConnection pc) => $"{n}: connection {pc.ConnectionState}, ice {pc.IceConnectionState}" + (pc is SpawnDev.RTC.Desktop.DesktopRTCPeerConnection d ? $" [{d.GetIceDiagnostics()}]" : "");
                throw new Exception($"swarm-ctl did not open within 20 s ({D("A", pcA)}; {D("B", pcB)})"); // PLAN-Swarm 2a diagnostics
            }
            return new Link { PcA = pcA, PcB = pcB, A = new RtcSwarmControlChannel(pcA, dcA), B = new RtcSwarmControlChannel(pcB, await dcB.Task) };
        }

        private sealed record Swarm(SwarmKey Root, byte[] HiveId);

        private async Task<Swarm> NewSwarmAsync()
        {
            var root = await SwarmKey.GenerateAsync(Crypto);
            return new Swarm(root, await SwarmKey.HiveIdAsync(Crypto, root.PublicKey));
        }

        /// <summary>A device's verifier, paired to the swarm and holding <paramref name="registry"/>.</summary>
        private async Task<RegistryVerifier> PairedVerifierAsync(Swarm s, SwarmRegistry registry)
        {
            var v = new RegistryVerifier(Crypto, s.HiveId, s.Root.PublicKey);
            var d = await v.AcceptAsync(registry.ToWire());
            if (d != RegistryDecision.Accepted) throw new Exception($"test setup: registry rejected ({d})");
            return v;
        }

        private Task<SwarmRegistry> RegistryAsync(Swarm s, ulong seq, SwarmMember[] members, SwarmRevocation[]? revoked = null) =>
            SwarmRegistry.CreateSignedAsync(s.Root, s.HiveId, seq, members, new[] { new SwarmOwner(s.Root.PublicKey, "root", 1) }, revoked ?? Array.Empty<SwarmRevocation>());

        private static void ExpectFailure(SwarmHandshakeResult r, HandshakeFailure expected, string who) =>
            Expect(r.Failure == expected, $"{who}: expected {expected}, got {r.Failure} ({r.Detail})");

        /// <summary>Records what a side sends, so a test can replay it elsewhere.</summary>
        private sealed class RecordingChannel : ISwarmControlChannel
        {
            private readonly ISwarmControlChannel _inner;
            public List<byte[]> Sent { get; } = new();
            public RecordingChannel(ISwarmControlChannel inner) => _inner = inner;
            public void Send(byte[] message) { Sent.Add(message); _inner.Send(message); }
            public ValueTask<byte[]> ReceiveAsync(CancellationToken ct) => _inner.ReceiveAsync(ct);
            public Task<RTCDtlsFingerprints?> GetVerifiedFingerprintsAsync() => _inner.GetVerifiedFingerprintsAsync();
            public void Close() => _inner.Close();
        }

        /// <summary>
        /// A hand-driven peer: sends a Hello claiming <paramref name="claimedKey"/>, reads the other side's Hello, then sends
        /// whatever proof <paramref name="makeProof"/> returns.
        /// </summary>
        private static async Task ScriptedPeerAsync(ISwarmControlChannel ch, Swarm s, byte[] claimedKey, ulong registrySeq,
            Func<byte[] /*myHello*/, byte[] /*theirHello*/, RTCDtlsFingerprints, Task<byte[]>> makeProof)
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var myHello = new SwarmHello(SwarmHello.CurrentVersion, s.HiveId, claimedKey, RandomNumberGenerator.GetBytes(32), registrySeq).ToBytes();
            ch.Send(new SwarmFrame(SwarmFrameType.Hello, myHello).ToBytes());
            var theirs = SwarmFrame.Parse(await ch.ReceiveAsync(cts.Token));
            // Both sides send their rotation chain after Hello and, from version 5, the registries theirs follows (this peer has neither).
            ch.Send(new SwarmFrame(SwarmFrameType.Rotations, new SpawnDev.Swarm.Canonical.CanonicalWriter().Tag(HandshakeTags.Rotations)
                .List(Array.Empty<byte[]>(), (w, x) => w.Bytes(x)).List(Array.Empty<byte[]>(), (w, x) => w.Bytes(x)).ToArray()).ToBytes());
            var rotations = SwarmFrame.Parse(await ch.ReceiveAsync(cts.Token));
            if (rotations.Type != SwarmFrameType.Rotations) throw new Exception($"scripted peer: expected Rotations, got {rotations.Type}");
            var fps = await ch.GetVerifiedFingerprintsAsync() ?? throw new Exception("scripted peer: no fingerprints");
            ch.Send(new SwarmFrame(SwarmFrameType.Proof, await makeProof(myHello, theirs.Body, fps)).ToBytes());
        }

        /// <summary>Two enrolled devices authenticate each other; each learns the other's key and role.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Handshake_EnrolledPeers_Authenticate()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey, SwarmRole.Coordinator) });
            using var link = await ConnectAsync();
            var ra = new SwarmHandshake(Crypto, a, await PairedVerifierAsync(s, reg)).RunAsync(link.A);
            var rb = new SwarmHandshake(Crypto, b, await PairedVerifierAsync(s, reg)).RunAsync(link.B);
            var (resA, resB) = (await ra, await rb);
            Expect(resA.Succeeded, $"A failed: {resA.Failure} ({resA.Detail})");
            Expect(resB.Succeeded, $"B failed: {resB.Failure} ({resB.Detail})");
            Expect(resA.PeerDevicePublicKey!.AsSpan().SequenceEqual(b.PublicKey), "A authenticated the wrong key");
            Expect(resB.PeerDevicePublicKey!.AsSpan().SequenceEqual(a.PublicKey), "B authenticated the wrong key");
            Expect(resA.PeerRole == SwarmRole.Coordinator, $"A sees B as {resA.PeerRole}, expected Coordinator");
            Expect(resB.PeerRole == SwarmRole.Worker, $"B sees A as {resB.PeerRole}, expected Worker");
        }

        /// <summary>A device that is not in the registry is refused.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Handshake_UnenrolledPeer_Rejected()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey) });
            using var link = await ConnectAsync();
            var ra = new SwarmHandshake(Crypto, a, await PairedVerifierAsync(s, reg)).RunAsync(link.A);
            var rb = new SwarmHandshake(Crypto, b, await PairedVerifierAsync(s, reg)).RunAsync(link.B);
            var (resA, resB) = (await ra, await rb);
            ExpectFailure(resA, HandshakeFailure.PeerNotEnrolled, "A");
            Expect(!resB.Succeeded, "the unenrolled side reported success");
        }

        /// <summary>A device revoked in the registry is refused even though it is still listed.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Handshake_RevokedPeer_Rejected()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) }, new[] { new SwarmRevocation(b.PublicKey, 2, "stolen") });
            using var link = await ConnectAsync();
            var ra = new SwarmHandshake(Crypto, a, await PairedVerifierAsync(s, reg)).RunAsync(link.A);
            var rb = new SwarmHandshake(Crypto, b, await PairedVerifierAsync(s, reg)).RunAsync(link.B);
            var (resA, resB) = (await ra, await rb);
            ExpectFailure(resA, HandshakeFailure.PeerRevoked, "A");
            Expect(!resB.Succeeded, "the revoked side reported success");
        }

        /// <summary>The side with the older registry verifies and adopts the newer one before judging membership.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Handshake_NewerRegistry_AdoptedFirst()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var old = await RegistryAsync(s, 1, new[] { Member(a.PublicKey) });
            var newer = await RegistryAsync(s, 2, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var va = await PairedVerifierAsync(s, old);
            using var link = await ConnectAsync();
            var ra = new SwarmHandshake(Crypto, a, va).RunAsync(link.A);
            var rb = new SwarmHandshake(Crypto, b, await PairedVerifierAsync(s, newer)).RunAsync(link.B);
            var (resA, resB) = (await ra, await rb);
            Expect(resA.Succeeded, $"A failed: {resA.Failure} ({resA.Detail})");
            Expect(resB.Succeeded, $"B failed: {resB.Failure} ({resB.Detail})");
            Expect(va.Current!.Seq == 2, $"A's registry is seq {va.Current.Seq}, expected 2 after the handshake");
        }

        /// <summary>Claiming an enrolled device key without holding it fails: the proof is signed by another key.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Handshake_ForgedIdentity_Rejected()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var victim = await SwarmKey.GenerateAsync(Crypto);
            var attacker = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(victim.PublicKey) });
            using var link = await ConnectAsync();
            var ra = new SwarmHandshake(Crypto, a, await PairedVerifierAsync(s, reg)).RunAsync(link.A);
            var scripted = ScriptedPeerAsync(link.B, s, victim.PublicKey, 1, async (mine, theirs, fps) =>
            {
                var theirKey = SwarmHello.Parse(theirs).DevicePublicKey;
                var t = await Crypto.Digest("SHA-256", HandshakeTranscript.TranscriptInput(mine, victim.PublicKey, theirs, theirKey));
                return await attacker.SignAsync(HandshakeTranscript.ProofInput(t, fps.Local, fps.Remote));
            });
            var resA = await ra;
            try { await scripted; } catch { }
            ExpectFailure(resA, HandshakeFailure.BadProof, "A");
        }

        /// <summary>A real proof captured from one connection is refused on another: other nonces, other fingerprints.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Handshake_ReplayedProof_Rejected()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });

            byte[] capturedProof;
            using (var first = await ConnectAsync())
            {
                var recB = new RecordingChannel(first.B);
                var ra = new SwarmHandshake(Crypto, a, await PairedVerifierAsync(s, reg)).RunAsync(first.A);
                var rb = new SwarmHandshake(Crypto, b, await PairedVerifierAsync(s, reg)).RunAsync(recB);
                var (r1, r2) = (await ra, await rb);
                Expect(r1.Succeeded && r2.Succeeded, $"the genuine first handshake failed: {r1.Failure} / {r2.Failure}");
                capturedProof = SwarmFrame.Parse(recB.Sent.Single(m => m[0] == (byte)SwarmFrameType.Proof)).Body;
            }

            using var second = await ConnectAsync();
            var ra2 = new SwarmHandshake(Crypto, a, await PairedVerifierAsync(s, reg)).RunAsync(second.A);
            var replay = ScriptedPeerAsync(second.B, s, b.PublicKey, 1, (_, _, _) => Task.FromResult(capturedProof));
            var res = await ra2;
            try { await replay; } catch { }
            ExpectFailure(res, HandshakeFailure.BadProof, "A on the second connection");
        }

        /// <summary>
        /// A relay that terminates DTLS on both sides and forwards every message unchanged (a real man in the middle): both
        /// genuine, enrolled devices fail, because each sees the relay's certificate, not the other device's.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Handshake_RelayMitm_Rejected()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            using var toA = await ConnectAsync();   // A <-> relay side 1
            using var toB = await ConnectAsync();   // relay side 2 <-> B
            using var stop = new CancellationTokenSource();
            async Task Pump(ISwarmControlChannel from, ISwarmControlChannel to)
            {
                try { while (true) to.Send(await from.ReceiveAsync(stop.Token)); } catch { }
            }
            var p1 = Pump(toA.B, toB.A);
            var p2 = Pump(toB.A, toA.B);
            var ra = new SwarmHandshake(Crypto, a, await PairedVerifierAsync(s, reg)).RunAsync(toA.A);
            var rb = new SwarmHandshake(Crypto, b, await PairedVerifierAsync(s, reg)).RunAsync(toB.B);
            var (resA, resB) = (await ra, await rb);
            stop.Cancel();
            await Task.WhenAll(p1, p2);
            Expect(!resA.Succeeded && !resB.Succeeded, $"a relayed handshake succeeded: A={resA.Failure}, B={resB.Failure}");
            Expect(resA.Failure == HandshakeFailure.BadProof || resB.Failure == HandshakeFailure.BadProof,
                $"neither side caught the relay with BadProof: A={resA.Failure} ({resA.Detail}), B={resB.Failure} ({resB.Detail})");
        }

        /// <summary>A peer announcing a handshake version below the minimum is refused; there is no fallback.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Handshake_VersionDowngrade_Rejected()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            using var link = await ConnectAsync();
            var ra = new SwarmHandshake(Crypto, a, await PairedVerifierAsync(s, reg)).RunAsync(link.A);
            var rb = new SwarmHandshake(Crypto, b, await PairedVerifierAsync(s, reg)) { AnnouncedVersion = 0 }.RunAsync(link.B);
            var (resA, _) = (await ra, await rb);
            ExpectFailure(resA, HandshakeFailure.VersionTooOld, "A");
        }

        /// <summary>A silent peer makes the handshake fail with Timeout close to the configured time, and the channel closes.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Handshake_Timeout_Closes()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey) });
            using var link = await ConnectAsync();
            var sw = Stopwatch.StartNew();
            var res = await new SwarmHandshake(Crypto, a, await PairedVerifierAsync(s, reg)) { Timeout = TimeSpan.FromSeconds(2) }.RunAsync(link.A);
            sw.Stop();
            ExpectFailure(res, HandshakeFailure.Timeout, "A");
            Expect(sw.Elapsed >= TimeSpan.FromSeconds(1.9) && sw.Elapsed < TimeSpan.FromSeconds(10), $"timed out after {sw.Elapsed.TotalSeconds:0.00} s, expected about 2 s");
        }

        /// <summary>
        /// The last message on a control channel arrives although its sender closes right behind it (Worf, 2026-12-24): closing a connection
        /// discards what is still under way, so Close waits until the peer, which has read it, closes. Large here, so that it IS
        /// still under way at the close. When the peer had the last word Close does not wait, and a peer that never closes holds it
        /// up for LastMessageWait only.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task ControlChannel_Close_LastMessageArrives()
        {
            async Task<double> SecondsUntilClosed(RtcSwarmControlChannel ch)
            {
                var sw = Stopwatch.StartNew();
                Expect(await Task.WhenAny(ch.Closed, Task.Delay(40_000)) == ch.Closed, "the channel never closed");
                return sw.Elapsed.TotalSeconds;
            }
            var last = RandomNumberGenerator.GetBytes(200 * 1024);
            using (var link = await ConnectAsync())
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(40));
                link.A.Send(last);
                link.A.Close();
                byte[] got;
                try { got = await link.B.ReceiveAsync(cts.Token); }
                catch (Exception ex) { throw new Exception($"the last message was lost: {ex.Message}"); }
                Expect(got.AsSpan().SequenceEqual(last), $"the last message arrived changed ({got.Length} bytes)");
                Expect(!link.A.Closed.IsCompleted, "A closed before B did");
                link.B.Close(); // read: B has nothing to say, so this closes at once, and that is what A waits for
                var b = await SecondsUntilClosed(link.B);
                var a = await SecondsUntilClosed(link.A);
                Expect(b < 2 && a < 3, $"after B read the last message, B took {b:0.0} s to close and A {a:0.0} s");
            }
            using (var link = await ConnectAsync())
            {
                link.A.Send(new byte[] { 1 });
                link.A.Close();
                var s = await SecondsUntilClosed(link.A);
                var limit = RtcSwarmControlChannel.LastMessageWait.TotalSeconds;
                Expect(s > limit - 1 && s < limit + 5, $"with a peer that never closes, A closed after {s:0.0} s, expected about {limit:0} s");
            }
        }

        /// <summary>The proof covers every byte of both Hellos: a changed version or registry seq makes it fail to verify.</summary>
        [TestMethod]
        public async Task Handshake_ProofCoversWholeHello()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var fpL = RTCCertificateFingerprint.FromSdpForm("sha-256", new string('a', 64));
            var fpR = RTCCertificateFingerprint.FromSdpForm("sha-256", new string('b', 64));
            var nonce = new byte[32];
            var helloA = new SwarmHello(1, s.HiveId, a.PublicKey, nonce, 1).ToBytes();
            var helloB = new SwarmHello(1, s.HiveId, b.PublicKey, nonce, 1).ToBytes();
            var t = await Crypto.Digest("SHA-256", HandshakeTranscript.TranscriptInput(helloA, a.PublicKey, helloB, b.PublicKey));
            var sig = await a.SignAsync(HandshakeTranscript.ProofInput(t, fpL, fpR));
            Expect(await SwarmKey.VerifyAsync(Crypto, a.PublicKey, HandshakeTranscript.ProofInput(t, fpL, fpR), sig), "the genuine proof did not verify");

            foreach (var (what, alteredB) in new[] {
                ("version", new SwarmHello(2, s.HiveId, b.PublicKey, nonce, 1).ToBytes()),
                ("registry seq", new SwarmHello(1, s.HiveId, b.PublicKey, nonce, 9).ToBytes()),
                ("nonce", new SwarmHello(1, s.HiveId, b.PublicKey, Enumerable.Repeat((byte)7, 32).ToArray(), 1).ToBytes()) })
            {
                var t2 = await Crypto.Digest("SHA-256", HandshakeTranscript.TranscriptInput(helloA, a.PublicKey, alteredB, b.PublicKey));
                Expect(!await SwarmKey.VerifyAsync(Crypto, a.PublicKey, HandshakeTranscript.ProofInput(t2, fpL, fpR), sig), $"the proof still verified with the peer's {what} changed");
            }
            Expect(!await SwarmKey.VerifyAsync(Crypto, a.PublicKey, HandshakeTranscript.ProofInput(t, fpR, fpL), sig), "the proof verified with the fingerprints swapped");
        }
    }
}
