using SpawnDev.RTC;
using SpawnDev.SpawnJS.Cryptography;
using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;

namespace SpawnDev.Swarm.Transport
{
    /// <summary>One end of a <see cref="SwarmLink"/>, handed to the session factory.</summary>
    /// <param name="Name">"A" or "B".</param>
    /// <param name="PeerDevicePublicKey">The OTHER end's device key, authenticated by the handshake.</param>
    /// <param name="Verifier">This end's verifier.</param>
    /// <param name="Control">This end's swarm-ctl channel (the handshake already ran on it).</param>
    /// <param name="Bulk">This end's swarm-bulk channel.</param>
    public sealed record SwarmLinkEnd(string Name, byte[] PeerDevicePublicKey, RegistryVerifier Verifier, RtcSwarmControlChannel Control, RtcSwarmControlChannel Bulk)
    {
        /// <summary>The handshake version the peer announced; pass it to the session (<see cref="SwarmSession.PeerVersion"/>).</summary>
        public ushort PeerVersion { get; init; }
    }

    /// <summary>
    /// Two devices connected IN ONE PROCESS over real RTC (real DTLS, real data channels, the real handshake), with an
    /// authenticated session on each side, created but not started. For tests of anything built on Swarm sessions (Lore asked
    /// for it for SpawnGen's M4 gate, 2026-11-30): the same setup the Swarm suite uses, so consumers do not copy test code.
    /// <para>Production peers meet through <see cref="SwarmConnector"/> instead. Register handlers on <see cref="A"/> and
    /// <see cref="B"/>, then call <see cref="SwarmSession.Start"/> on each. Dispose the link to close both sessions and both
    /// peer connections.</para>
    /// </summary>
    public sealed class SwarmLink : IDisposable
    {
        /// <summary>Device A's peer connection.</summary>
        public IRTCPeerConnection PcA { get; }
        /// <summary>Device B's peer connection.</summary>
        public IRTCPeerConnection PcB { get; }
        /// <summary>A's swarm-ctl channel.</summary>
        public RtcSwarmControlChannel CtlA { get; }
        /// <summary>A's swarm-bulk channel.</summary>
        public RtcSwarmControlChannel BulkA { get; }
        /// <summary>B's swarm-ctl channel.</summary>
        public RtcSwarmControlChannel CtlB { get; }
        /// <summary>B's swarm-bulk channel.</summary>
        public RtcSwarmControlChannel BulkB { get; }
        /// <summary>A's session with B (created, not started).</summary>
        public SwarmSession A { get; }
        /// <summary>B's session with A (created, not started).</summary>
        public SwarmSession B { get; }

        private SwarmLink(IRTCPeerConnection pcA, IRTCPeerConnection pcB, RtcSwarmControlChannel ctlA, RtcSwarmControlChannel bulkA,
            RtcSwarmControlChannel ctlB, RtcSwarmControlChannel bulkB, SwarmSession a, SwarmSession b)
        {
            (PcA, PcB, CtlA, BulkA, CtlB, BulkB, A, B) = (pcA, pcB, ctlA, bulkA, ctlB, bulkB, a, b);
        }

        /// <summary>
        /// Connects device A and device B over real RTC in this process, runs the handshake on both sides, and creates a session on
        /// each. Throws when the data channels do not open within <paramref name="openTimeout"/> (saying where it stuck) or when
        /// either handshake fails (for example, a device missing from the other's registry); the peer connections are closed then.
        /// </summary>
        /// <param name="crypto">The platform's crypto.</param>
        /// <param name="keyA">Device A's key (with its private key).</param>
        /// <param name="verifierA">A's verifier, holding a registry that enrolls B.</param>
        /// <param name="keyB">Device B's key (with its private key).</param>
        /// <param name="verifierB">B's verifier, holding a registry that enrolls A.</param>
        /// <param name="createSession">Creates each end's session (to set init-only options such as
        /// <see cref="SwarmSession.MissedBeatsBeforeClose"/>). Default: <c>new SwarmSession(end.PeerDevicePublicKey, end.Verifier, end.Control, end.Bulk)</c>.
        /// It must use the end's channels; it is called once per end, A first.</param>
        /// <param name="openTimeout">How long the data channels may take to open. Default 20 s.</param>
        /// <param name="rtcConfig">The peer connections' config, for both ends (null: defaults). On desktop the SCTP burst settings cap data
        /// channel throughput: the defaults (4 chunks per 50 ms) move about 0.1 MB/s, measured 2026-11-30; see
        /// <see cref="RTCPeerConnectionConfig.X_SctpMaxBurst"/>.</param>
        public static async Task<SwarmLink> ConnectAsync(IPortableCrypto crypto, SwarmKey keyA, RegistryVerifier verifierA, SwarmKey keyB, RegistryVerifier verifierB,
            Func<SwarmLinkEnd, SwarmSession>? createSession = null, TimeSpan? openTimeout = null, RTCPeerConnectionConfig? rtcConfig = null)
        {
            ArgumentNullException.ThrowIfNull(crypto);
            ArgumentNullException.ThrowIfNull(keyA); ArgumentNullException.ThrowIfNull(verifierA);
            ArgumentNullException.ThrowIfNull(keyB); ArgumentNullException.ThrowIfNull(verifierB);
            var pcA = RTCPeerConnectionFactory.Create(rtcConfig ?? new RTCPeerConnectionConfig());
            var pcB = RTCPeerConnectionFactory.Create(rtcConfig ?? new RTCPeerConnectionConfig());
            try
            {
                pcA.OnIceCandidate += c => { if (c != null) _ = pcB.AddIceCandidate(c); };
                pcB.OnIceCandidate += c => { if (c != null) _ = pcA.AddIceCandidate(c); };
                var bChannels = new Dictionary<string, TaskCompletionSource<RtcSwarmControlChannel>>
                {
                    [RtcSwarmControlChannel.Label] = new(TaskCreationOptions.RunContinuationsAsynchronously),
                    [SwarmSession.BulkLabel] = new(TaskCreationOptions.RunContinuationsAsynchronously),
                };
                pcB.OnDataChannel += ch =>
                {
                    // Wrap at once, so messages sent before the session starts are buffered, not lost.
                    if (!bChannels.TryGetValue(ch.Label, out var slot)) return;
                    var opened = 0;
                    void Opened() { if (Interlocked.Exchange(ref opened, 1) == 0) slot.TrySetResult(new RtcSwarmControlChannel(pcB, ch)); }
                    ch.OnOpen += Opened; // first this, so that an opening between the two lines is not missed
                    if (ch.ReadyState == "open") Opened();
                };
                async Task<RtcSwarmControlChannel> OpenOnA(string label)
                {
                    var dc = pcA.CreateDataChannel(label);
                    var open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    dc.OnOpen += () => open.TrySetResult();
                    var wrapper = new RtcSwarmControlChannel(pcA, dc); // wrapped before it can receive anything
                    if (dc.ReadyState == "open") open.TrySetResult();
                    await open.Task;
                    return wrapper;
                }
                var ctlATask = OpenOnA(RtcSwarmControlChannel.Label);
                var bulkATask = OpenOnA(SwarmSession.BulkLabel);
                var offer = await pcA.CreateOffer();
                await pcA.SetLocalDescription(offer);
                await pcB.SetRemoteDescription(offer);
                var answer = await pcB.CreateAnswer();
                await pcB.SetLocalDescription(answer);
                await pcA.SetRemoteDescription(answer);
                var all = Task.WhenAll(ctlATask, bulkATask, bChannels[RtcSwarmControlChannel.Label].Task, bChannels[SwarmSession.BulkLabel].Task);
                var timeout = openTimeout ?? TimeSpan.FromSeconds(20);
                if (await Task.WhenAny(all, Task.Delay(timeout)) != all)
                {
                    // Say WHERE it stuck (a bare timeout once hid the cause on GATEGAMER, 2026-11-29).
                    static string Pc(string n, IRTCPeerConnection pc) => $"{n}: connection {pc.ConnectionState}, ice {pc.IceConnectionState}, gathering {pc.IceGatheringState}, signaling {pc.SignalingState}" + (pc is SpawnDev.RTC.Desktop.DesktopRTCPeerConnection d ? $" [{d.GetIceDiagnostics()}]" : ""); // desktop: candidates and pair states (PLAN-Swarm 2a)
                    static string Done(Task t) => t.IsCompletedSuccessfully ? "open" : t.IsFaulted ? $"faulted ({t.Exception?.InnerException?.Message})" : "not open";
                    throw new TimeoutException($"SwarmLink: data channels did not open within {timeout.TotalSeconds:0} s ({Pc("A", pcA)}; {Pc("B", pcB)}; A ctl {Done(ctlATask)}, A bulk {Done(bulkATask)}, B ctl {Done(bChannels[RtcSwarmControlChannel.Label].Task)}, B bulk {Done(bChannels[SwarmSession.BulkLabel].Task)})");
                }
                var (ctlA, bulkA) = (await ctlATask, await bulkATask);
                var (ctlB, bulkB) = (await bChannels[RtcSwarmControlChannel.Label].Task, await bChannels[SwarmSession.BulkLabel].Task);

                // Both handshakes run at once (each waits for the other's messages).
                var ha = new SwarmHandshake(crypto, keyA, verifierA).RunAsync(ctlA);
                var hb = new SwarmHandshake(crypto, keyB, verifierB).RunAsync(ctlB);
                var (ra, rb) = (await ha, await hb);
                if (!ra.Succeeded || !rb.Succeeded)
                    throw new InvalidOperationException($"SwarmLink: handshake failed (A: {ra.Failure} {ra.Detail}; B: {rb.Failure} {rb.Detail})");
                if (!ra.PeerDevicePublicKey!.AsSpan().SequenceEqual(keyB.PublicKey) || !rb.PeerDevicePublicKey!.AsSpan().SequenceEqual(keyA.PublicKey))
                    throw new InvalidOperationException("SwarmLink: the handshake authenticated the wrong keys.");

                var create = createSession ?? (e => new SwarmSession(e.PeerDevicePublicKey, e.Verifier, e.Control, e.Bulk) { PeerVersion = e.PeerVersion });
                var a = create(new SwarmLinkEnd("A", keyB.PublicKey, verifierA, ctlA, bulkA) { PeerVersion = ra.PeerVersion });
                var b = create(new SwarmLinkEnd("B", keyA.PublicKey, verifierB, ctlB, bulkB) { PeerVersion = rb.PeerVersion });
                return new SwarmLink(pcA, pcB, ctlA, bulkA, ctlB, bulkB, a, b);
            }
            catch
            {
                try { pcA.Close(); } catch { } try { pcB.Close(); } catch { }
                pcA.Dispose(); pcB.Dispose();
                throw;
            }
        }

        /// <summary>Closes both sessions and both peer connections.</summary>
        public void Dispose()
        {
            A.Dispose(); B.Dispose();
            try { PcA.Close(); } catch { }
            try { PcB.Close(); } catch { }
            PcA.Dispose(); PcB.Dispose();
        }
    }
}
