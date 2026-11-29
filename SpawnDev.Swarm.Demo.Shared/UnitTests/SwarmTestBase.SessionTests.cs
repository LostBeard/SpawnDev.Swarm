using SpawnDev.RTC;
using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>The authenticated session (envelopes, per-channel Seq, fragmentation, the authorization gate, flow control) over REAL RTC.</summary>
    public abstract partial class SwarmTestBase
    {
        private sealed class SessionPair : IDisposable
        {
            public required IRTCPeerConnection PcA { get; init; }
            public required IRTCPeerConnection PcB { get; init; }
            public required SwarmSession A { get; init; }
            public required SwarmSession B { get; init; }
            public required RtcSwarmControlChannel CtlA { get; init; }
            public required RtcSwarmControlChannel BulkA { get; init; }
            public required RegistryVerifier VerifierA { get; init; }
            public required RegistryVerifier VerifierB { get; init; }
            public required Swarm Swarm { get; init; }
            public required SwarmKey KeyA { get; init; }
            public required SwarmKey KeyB { get; init; }
            public void Dispose()
            {
                A.Dispose(); B.Dispose();
                try { PcA.Close(); } catch { } try { PcB.Close(); } catch { }
                PcA.Dispose(); PcB.Dispose();
            }
        }

        /// <summary>
        /// Connects two peer connections with swarm-ctl and swarm-bulk, wraps each channel the moment it opens, runs the
        /// handshake on swarm-ctl, and creates (not starts) a session on each side.
        /// </summary>
        private async Task<SessionPair> ConnectSessionsAsync(SwarmRole roleA = SwarmRole.Worker, SwarmRole roleB = SwarmRole.Worker, long? highWaterA = null, int? windowB = null)
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey, roleA), Member(b.PublicKey, roleB) });
            var va = await PairedVerifierAsync(s, reg);
            var vb = await PairedVerifierAsync(s, reg);
            var l = await ConnectLinkAsync(a, va, b, vb);
            return new SessionPair
            {
                PcA = l.PcA, PcB = l.PcB, CtlA = l.CtlA, BulkA = l.BulkA,
                A = highWaterA is long hw ? new SwarmSession(b.PublicKey, va, l.CtlA, l.BulkA) { HighWaterBytes = hw } : new SwarmSession(b.PublicKey, va, l.CtlA, l.BulkA),
                B = windowB is int w ? new SwarmSession(a.PublicKey, vb, l.CtlB, l.BulkB) { ReceiveWindowFrames = w } : new SwarmSession(a.PublicKey, vb, l.CtlB, l.BulkB),
                VerifierA = va, VerifierB = vb, Swarm = s, KeyA = a, KeyB = b,
            };
        }

        private sealed record SessionLink(IRTCPeerConnection PcA, IRTCPeerConnection PcB, RtcSwarmControlChannel CtlA, RtcSwarmControlChannel BulkA, RtcSwarmControlChannel CtlB, RtcSwarmControlChannel BulkB);

        /// <summary>
        /// Connects two devices over REAL RTC with swarm-ctl and swarm-bulk, wraps each channel the moment it opens, and runs
        /// the handshake on swarm-ctl (both sides must succeed). Sessions are left to the caller.
        /// </summary>
        private async Task<SessionLink> ConnectLinkAsync(SwarmKey a, RegistryVerifier va, SwarmKey b, RegistryVerifier vb)
        {
            var pcA = RTCPeerConnectionFactory.Create(new RTCPeerConnectionConfig());
            var pcB = RTCPeerConnectionFactory.Create(new RTCPeerConnectionConfig());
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
                void Opened() => bChannels[ch.Label].TrySetResult(new RtcSwarmControlChannel(pcB, ch));
                if (ch.ReadyState == "open") Opened(); else ch.OnOpen += Opened;
            };
            async Task<RtcSwarmControlChannel> OpenOnA(string label)
            {
                var dc = pcA.CreateDataChannel(label);
                var open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                dc.OnOpen += () => open.TrySetResult();
                var wrapper = new RtcSwarmControlChannel(pcA, dc);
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
            if (await Task.WhenAny(all, Task.Delay(20000)) != all)
            {
                // Say WHERE it stuck: once on GATEGAMER (2026-11-29, Lease_PartitionHeal desktop, 1 failure in 5 full gates; 0 in 80
                // isolated and 4x-parallel runs) this timed out with no detail, so the cause could not be found.
                static string Pc(string n, IRTCPeerConnection pc) => $"{n}: connection {pc.ConnectionState}, ice {pc.IceConnectionState}, gathering {pc.IceGatheringState}, signaling {pc.SignalingState}";
                static string Done(Task t) => t.IsCompletedSuccessfully ? "open" : t.IsFaulted ? $"faulted ({t.Exception?.InnerException?.Message})" : "not open";
                throw new Exception($"data channels did not open within 20 s ({Pc("A", pcA)}; {Pc("B", pcB)}; A ctl {Done(ctlATask)}, A bulk {Done(bulkATask)}, B ctl {Done(bChannels[RtcSwarmControlChannel.Label].Task)}, B bulk {Done(bChannels[SwarmSession.BulkLabel].Task)})");
            }
            var (ctlA, bulkA) = (await ctlATask, await bulkATask);
            var (ctlB, bulkB) = (await bChannels[RtcSwarmControlChannel.Label].Task, await bChannels[SwarmSession.BulkLabel].Task);

            var ha = new SwarmHandshake(Crypto, a, va).RunAsync(ctlA);
            var hb = new SwarmHandshake(Crypto, b, vb).RunAsync(ctlB);
            var (ra, rb) = (await ha, await hb);
            if (!ra.Succeeded || !rb.Succeeded) throw new Exception($"test setup: handshake failed ({ra.Failure} / {rb.Failure})");
            if (!ra.PeerDevicePublicKey!.AsSpan().SequenceEqual(b.PublicKey) || !rb.PeerDevicePublicKey!.AsSpan().SequenceEqual(a.PublicKey)) throw new Exception("test setup: handshake authenticated the wrong keys");
            return new SessionLink(pcA, pcB, ctlA, bulkA, ctlB, bulkB);
        }

        private static async Task<T> Within<T>(Task<T> task, int ms, string what)
        {
            if (await Task.WhenAny(task, Task.Delay(ms)) != task) throw new Exception($"timed out after {ms} ms waiting for {what}");
            return await task;
        }

        /// <summary>A small message on swarm-ctl and a 1 MiB message on swarm-bulk (fragmented) arrive intact, on the right channel, with the right type.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_SmallAndLarge_RoundTrip()
        {
            using var p = await ConnectSessionsAsync();
            var got = new List<SwarmMessage>();
            var two = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            p.B.Register(0x164, SwarmRole.Worker, m => { lock (got) { got.Add(m); if (got.Count == 2) two.TrySetResult(); } return Task.CompletedTask; });
            p.A.Start(); p.B.Start();
            var small = new byte[] { 1, 2, 3 };
            var large = new byte[1024 * 1024];
            new Random(42).NextBytes(large);
            await p.A.SendAsync(0x164, small, SwarmChannelKind.Control);
            await p.A.SendAsync(0x164, large, SwarmChannelKind.Bulk);
            await Within(two.Task.ContinueWith(_ => 0), 30000, "both messages");
            var ctl = got.Single(m => m.Channel == SwarmChannelKind.Control);
            var bulk = got.Single(m => m.Channel == SwarmChannelKind.Bulk);
            Expect(ctl.Payload.AsSpan().SequenceEqual(small), "small payload differs");
            Expect(bulk.Payload.AsSpan().SequenceEqual(large), $"1 MiB payload differs ({bulk.Payload.Length} bytes received)");
            Expect(ctl.Type == 0x164 && bulk.Type == 0x164, "wrong type after reassembly");
            Expect(!p.B.Closed.IsCompleted, $"session closed: {(p.B.Closed.IsCompleted ? p.B.Closed.Result : SwarmCloseReason.Open)}");
        }

        /// <summary>
        /// A bulk handler that blocks (a consumer applying backpressure) does not hold up swarm-ctl: a control message sent
        /// after the stuck bulk message is still delivered. This is why the two channels have separate dispatch loops.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_SlowBulkHandler_DoesNotBlockControl()
        {
            using var p = await ConnectSessionsAsync();
            var bulkStuck = new TaskCompletionSource();
            var bulkEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var controlGot = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            p.B.Register(0x164, SwarmRole.Worker, m =>
            {
                if (m.Channel == SwarmChannelKind.Bulk) { bulkEntered.TrySetResult(); return bulkStuck.Task; }
                controlGot.TrySetResult();
                return Task.CompletedTask;
            });
            p.A.Start(); p.B.Start();
            await p.A.SendAsync(0x164, new byte[] { 1 }, SwarmChannelKind.Bulk);
            await Within(bulkEntered.Task.ContinueWith(_ => 0), 10000, "the bulk handler to start");
            await p.A.SendAsync(0x164, new byte[] { 2 }, SwarmChannelKind.Control);
            await Within(controlGot.Task.ContinueWith(_ => 0), 10000, "the control message while bulk is stuck");
            bulkStuck.TrySetResult();
        }

        /// <summary>
        /// The peer vanishes (its peer connection is closed outright, as when a tab or process dies): this side's session closes
        /// within the timeout, and sending on it fails. On desktop SIPSorcery's data-channel close is local only, so this relies
        /// on the session watching the peer connection's state (Data, 2026-11-29).
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Session_PeerVanishes_ClosesSession()
        {
            using var p = await ConnectSessionsAsync();
            p.B.Register(0x164, SwarmRole.Worker, _ => Task.CompletedTask);
            p.A.Start(); p.B.Start();
            try { p.PcA.Close(); } catch { }
            var reason = await Within(p.B.Closed, 45000, "B to notice A vanished");
            Expect(reason is SwarmCloseReason.ConnectionLost or SwarmCloseReason.ChannelClosed, $"expected ConnectionLost or ChannelClosed, got {reason}");
            var threw = false;
            try { await p.B.SendAsync(0x164, new byte[] { 1 }); } catch (InvalidOperationException) { threw = true; }
            Expect(threw, "sending on a closed session did not fail");
        }

        /// <summary>
        /// A closes its session (its peer connection stays up): B's session closes within 5 s with RemoteClosed and A's
        /// reason. Closing a data channel is local only on desktop (no SCTP stream reset), so this is the session's goodbye
        /// frame at work (Data, 2026-11-29).
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_LocalClose_PeerSeesRemoteClosed()
        {
            using var p = await ConnectSessionsAsync();
            p.A.Register(0x164, SwarmRole.Worker, _ => Task.CompletedTask);
            p.B.Register(0x164, SwarmRole.Worker, _ => Task.CompletedTask);
            p.A.Start(); p.B.Start();
            await p.A.SendAsync(0x164, new byte[] { 1 });
            p.A.Close();
            var reason = await Within(p.B.Closed, 5000, "B to learn A closed");
            Expect(reason == SwarmCloseReason.RemoteClosed, $"expected RemoteClosed, got {reason}");
            Expect(p.B.CloseDetail?.Contains("Local") == true, $"B's CloseDetail lacks A's reason: {p.B.CloseDetail}");
        }

        /// <summary>A handler that throws closes the session with HandlerFailed and the exception in CloseDetail, instead of silently stopping dispatch.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_HandlerThrows_ClosesSession()
        {
            using var p = await ConnectSessionsAsync();
            p.B.Register(0x164, SwarmRole.Worker, _ => throw new FormatException("bad input from test"));
            p.A.Start(); p.B.Start();
            await p.A.SendAsync(0x164, new byte[] { 1 });
            var reason = await Within(p.B.Closed, 10000, "B to close");
            Expect(reason == SwarmCloseReason.HandlerFailed, $"expected HandlerFailed, got {reason}");
            Expect(p.B.CloseDetail?.Contains("bad input from test") == true, $"CloseDetail does not carry the exception: {p.B.CloseDetail}");
            // The sender learns why (B's goodbye), not just that the channels went away.
            var aReason = await Within(p.A.Closed, 5000, "A to learn B closed");
            Expect(aReason == SwarmCloseReason.RemoteClosed && p.A.CloseDetail?.Contains("HandlerFailed") == true, $"A: expected RemoteClosed (HandlerFailed), got {aReason} ({p.A.CloseDetail})");
        }

        /// <summary>Messages sent before the receiving side starts its session are delivered, in order, once it starts.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_EarlyMessages_DeliveredInOrder()
        {
            using var p = await ConnectSessionsAsync();
            var got = new List<byte>();
            var five = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            p.B.Register(0x164, SwarmRole.Worker, m => { lock (got) { got.Add(m.Payload[0]); if (got.Count == 5) five.TrySetResult(); } return Task.CompletedTask; });
            p.A.Start();
            for (byte i = 1; i <= 5; i++) await p.A.SendAsync(0x164, new[] { i });
            await Task.Delay(500);          // all five are on B's side before B starts
            p.B.Start();
            await Within(five.Task.ContinueWith(_ => 0), 10000, "five early messages");
            Expect(got.SequenceEqual(new byte[] { 1, 2, 3, 4, 5 }), $"received {string.Join(",", got)}, expected 1,2,3,4,5");
        }

        /// <summary>A message type above the sender's role closes the session with Unauthorized; the handler never runs.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_UnauthorizedType_Closes()
        {
            using var p = await ConnectSessionsAsync(roleA: SwarmRole.Worker);
            var ran = false;
            p.B.Register(0x1C8, SwarmRole.Coordinator, _ => { ran = true; return Task.CompletedTask; });
            p.A.Start(); p.B.Start();
            await p.A.SendAsync(0x1C8, new byte[] { 9 });
            var reason = await Within(p.B.Closed, 10000, "B to close");
            Expect(reason == SwarmCloseReason.Unauthorized, $"expected Unauthorized, got {reason}");
            Expect(!ran, "the handler ran for an unauthorized sender");
        }

        /// <summary>A message type with no registered handler closes the session.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_UnknownType_Closes()
        {
            using var p = await ConnectSessionsAsync();
            p.B.Register(0x164, SwarmRole.Worker, _ => Task.CompletedTask);
            p.A.Start(); p.B.Start();
            await p.A.SendAsync(0x165, new byte[] { 1 });
            var reason = await Within(p.B.Closed, 10000, "B to close");
            Expect(reason == SwarmCloseReason.UnknownType, $"expected UnknownType, got {reason}");
        }

        /// <summary>Once B accepts a registry revoking A, A's next message closes the session: the role is re-read per message.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_RevokedPeer_NextMessageCloses()
        {
            using var p = await ConnectSessionsAsync();
            var count = 0;
            p.B.Register(0x164, SwarmRole.Worker, _ => { Interlocked.Increment(ref count); return Task.CompletedTask; });
            p.A.Start(); p.B.Start();
            await p.A.SendAsync(0x164, new byte[] { 1 });
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (Volatile.Read(ref count) == 0 && DateTime.UtcNow < deadline) await Task.Delay(20);
            Expect(count == 1, "the first message was not delivered");
            var revoking = await RegistryAsync(p.Swarm, 2, new[] { Member(p.KeyA.PublicKey), Member(p.KeyB.PublicKey) }, new[] { new SwarmRevocation(p.KeyA.PublicKey, 3, "lost") });
            Expect(await p.VerifierB.AcceptAsync(revoking.ToWire()) == RegistryDecision.Accepted, "test setup: revoking registry rejected");
            await p.A.SendAsync(0x164, new byte[] { 2 });
            var reason = await Within(p.B.Closed, 10000, "B to close");
            Expect(reason == SwarmCloseReason.Revoked, $"expected Revoked, got {reason}");
            Expect(count == 1, $"a message from the revoked peer was handled ({count} handled)");
        }

        /// <summary>OnRegistryChanged closes the session at once when the peer is revoked, without waiting for its next message.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_RevokedPeer_OnRegistryChangedCloses()
        {
            using var p = await ConnectSessionsAsync();
            p.B.Register(0x164, SwarmRole.Worker, _ => Task.CompletedTask);
            p.A.Start(); p.B.Start();
            p.B.OnRegistryChanged();
            Expect(!p.B.Closed.IsCompleted, "OnRegistryChanged closed a session whose peer is still enrolled");
            var revoking = await RegistryAsync(p.Swarm, 2, new[] { Member(p.KeyA.PublicKey), Member(p.KeyB.PublicKey) }, new[] { new SwarmRevocation(p.KeyA.PublicKey, 3, "lost") });
            Expect(await p.VerifierB.AcceptAsync(revoking.ToWire()) == RegistryDecision.Accepted, "test setup: revoking registry rejected");
            p.B.OnRegistryChanged();
            var reason = await Within(p.B.Closed, 2000, "B to close");
            Expect(reason == SwarmCloseReason.Revoked, $"expected Revoked, got {reason}");
        }

        /// <summary>An envelope whose Seq is not greater than the last on its channel (a replay or duplicate) closes the session.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task Session_SeqReplay_Closes()
        {
            using var p = await ConnectSessionsAsync();
            var handled = 0;
            p.B.Register(0x164, SwarmRole.Worker, _ => { Interlocked.Increment(ref handled); return Task.CompletedTask; });
            p.A.Start(); p.B.Start();
            await p.A.SendAsync(0x164, new byte[] { 1 });   // Seq 1 on swarm-ctl
            // Hand-built envelope reusing Seq 1 on the same channel, sent raw past A's session.
            var replay = new CanonicalWriter().U16(0x164).Bytes(new byte[16]).U64(1).Bytes(new byte[] { 2 }).ToArray();
            p.CtlA.DataChannel.Send(replay);
            var reason = await Within(p.B.Closed, 10000, "B to close");
            Expect(reason == SwarmCloseReason.SeqViolation, $"expected SeqViolation, got {reason}");
            Expect(handled == 1, $"{handled} messages handled, expected only the first");
        }

        /// <summary>
        /// A peer that sends past its credit (raw frames, bypassing its own session, which would wait) overruns the
        /// one-window inbound queue and is closed; an unrelated session keeps working.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Session_Overrun_ClosesOnlyThatPeer()
        {
            using var flood = await ConnectSessionsAsync();
            using var calm = await ConnectSessionsAsync();
            var stuck = new TaskCompletionSource();     // B's handler never returns, so its queue only fills
            flood.B.Register(0x164, SwarmRole.Worker, _ => stuck.Task);
            var calmGot = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            calm.B.Register(0x164, SwarmRole.Worker, _ => { calmGot.TrySetResult(); return Task.CompletedTask; });
            flood.A.Start(); flood.B.Start(); calm.A.Start(); calm.B.Start();
            try
            {
                for (ulong i = 1; i <= (ulong)flood.B.ReceiveWindowFrames + 100 && !flood.B.Closed.IsCompleted; i++)
                {
                    flood.CtlA.DataChannel.Send(new CanonicalWriter().U16(0x164).Bytes(new byte[16]).U64(i).Bytes(new byte[] { 1 }).ToArray());
                    if (i % 32 == 0) await Task.Delay(1);
                }
            }
            catch { }                                    // the channel closes under the flood once B shuts it
            var reason = await Within(flood.B.Closed, 15000, "the flooded side to close");
            Expect(reason == SwarmCloseReason.Overrun, $"expected Overrun, got {reason}");
            await calm.A.SendAsync(0x164, new byte[] { 1 });
            await Within(calmGot.Task.ContinueWith(_ => 0), 10000, "the calm session's message");
            Expect(!calm.B.Closed.IsCompleted, "the calm session closed");
            stuck.TrySetResult();
        }

        /// <summary>
        /// A slow consumer slows the sender instead of being overrun (Data, 2026-11-29): B's handler is held, so B returns no
        /// credit and A's sends wait once A has a window outstanding; B stays open; on release every message arrives. Then a
        /// message far larger than the window (fragments return credit as they are reassembled) still gets through.
        /// </summary>
        [TestMethod(Timeout = 120_000)]
        public async Task Session_SlowConsumer_SlowsSender()
        {
            const int window = SwarmSession.InitialCreditFrames;   // the smallest window: 32 frames
            using var p = await ConnectSessionsAsync(windowB: window);
            var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var received = 0;
            const int messages = 200;
            var all = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            byte[]? big = null;
            var bigGot = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            p.B.Register(0x164, SwarmRole.Worker, async _ => { await gate.Task; if (Interlocked.Increment(ref received) == messages) all.TrySetResult(); });
            p.B.Register(0x165, SwarmRole.Worker, m => { big = m.Payload; bigGot.TrySetResult(); return Task.CompletedTask; });
            p.A.Start(); p.B.Start();
            var sent = 0;
            var sender = Task.Run(async () => { for (int i = 0; i < messages; i++) { await p.A.SendAsync(0x164, new byte[] { (byte)i }); Interlocked.Increment(ref sent); } });
            await Task.Delay(3000);
            var sentWhileHeld = Volatile.Read(ref sent);
            Expect(!p.B.Closed.IsCompleted, $"B closed while its handler was slow: {(p.B.Closed.IsCompleted ? p.B.Closed.Result : default)}");
            Expect(!sender.IsCompleted, "every send completed while B's handler was held: no backpressure");
            Expect(sentWhileHeld <= window + 1, $"{sentWhileHeld} sends completed while B held its handler; the window is {window}");
            gate.TrySetResult();
            await Within(all.Task.ContinueWith(_ => 0), 60000, "every message after release");
            await sender;
            Expect(!p.B.Closed.IsCompleted, "B closed after release");

            var payload = new byte[4 * 1024 * 1024];   // ~65 fragments, twice the window
            new Random(7).NextBytes(payload);
            await p.A.SendAsync(0x165, payload, SwarmChannelKind.Bulk);
            await Within(bigGot.Task.ContinueWith(_ => 0), 60000, "the 4 MiB message");
            Expect(big!.AsSpan().SequenceEqual(payload), "the 4 MiB message arrived altered");
        }

        /// <summary>
        /// With a small high-water mark, rapid sends never push a channel's buffered amount past the mark by more than one
        /// message: SendAsync waits for the channel to drain instead of letting the buffer grow.
        /// </summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Session_Backpressure_BoundsBufferedAmount()
        {
            using var p = await ConnectSessionsAsync(highWaterA: 128 * 1024);
            var received = 0;
            var all = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            const int messages = 40;   // 2.4 MB: enough to pass the 128 KiB mark many times; desktop SCTP drains slowly at this mark
            p.B.Register(0x164, SwarmRole.Worker, _ => { if (Interlocked.Increment(ref received) == messages) all.TrySetResult(); return Task.CompletedTask; });
            var a = p.A;
            var dc = p.BulkA.DataChannel;
            p.B.Start();
            a.Start();
            long maxBuffered = 0;
            var payload = new byte[60 * 1024];
            for (int i = 0; i < messages; i++)
            {
                await a.SendAsync(0x164, payload, SwarmChannelKind.Bulk);
                maxBuffered = Math.Max(maxBuffered, dc.BufferedAmount);
            }
            await Within(all.Task.ContinueWith(_ => 0), 60000, "all messages to arrive");
            var bound = a.HighWaterBytes + SwarmSession.MaxFragmentBytes;
            Expect(maxBuffered <= bound, $"buffered amount reached {maxBuffered:N0} bytes, bound {bound:N0}");
        }
    }
}
