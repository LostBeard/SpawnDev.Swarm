using System.Security.Cryptography;
using System.Threading.Channels;
using SpawnDev.RTC;
using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Registry;

namespace SpawnDev.Swarm.Transport
{
    /// <summary>Which data channel a message travels on.</summary>
    public enum SwarmChannelKind : byte
    {
        /// <summary><c>swarm-ctl</c>: handshake, control, cancel. Small messages; never blocked behind a large one.</summary>
        Control = 0,
        /// <summary><c>swarm-bulk</c>: payloads. Large messages are fragmented here.</summary>
        Bulk = 1,
    }

    /// <summary>A received application message.</summary>
    public sealed record SwarmMessage(ushort Type, byte[] MsgId, ulong Seq, SwarmChannelKind Channel, byte[] Payload);

    /// <summary>Why a session closed.</summary>
    public enum SwarmCloseReason
    {
        /// <summary>Still open.</summary>
        Open,
        /// <summary>Closed by this side.</summary>
        Local,
        /// <summary>A data channel closed.</summary>
        ChannelClosed,
        /// <summary>A message could not be decoded.</summary>
        Malformed,
        /// <summary>A Seq on a channel was not strictly increasing (a replay, a duplicate, or reordering).</summary>
        SeqViolation,
        /// <summary>The peer sent a message type no handler is registered for.</summary>
        UnknownType,
        /// <summary>The peer's role is below the minimum for a message type it sent.</summary>
        Unauthorized,
        /// <summary>The peer's device key was revoked, or removed from the registry.</summary>
        Revoked,
        /// <summary>The peer overran a bounded inbound queue, or a reassembled message exceeded the size limit.</summary>
        Overrun,
        /// <summary>
        /// The peer connection reached <c>failed</c> or <c>closed</c>. A peer that vanishes (closed tab, crashed process,
        /// network gone) is detected this way even when its data channels never report a close: SIPSorcery's data-channel close is
        /// local only (Data, 2026-11-29).
        /// </summary>
        ConnectionLost,
        /// <summary>A registered handler threw. The session closes rather than silently stopping that channel's dispatch; see <see cref="SwarmSession.CloseDetail"/>.</summary>
        HandlerFailed,
    }

    /// <summary>
    /// An authenticated connection to one peer, created after <see cref="Handshake.SwarmHandshake"/> succeeds.
    /// <para>Rules (PLAN-Swarm.md, "Messages after the handshake", "Authorization", "Transport and flow control"):</para>
    /// <list type="bullet">
    /// <item>Every message is an envelope <c>{ Type u16, MsgId 16 bytes, Seq u64, Payload }</c> in canonical bytes. Seq is
    /// counted per channel and must be strictly increasing; anything else closes the session.</item>
    /// <item>Every message type is registered with a minimum role (<see cref="Register"/>); there is no way to register a
    /// handler without one. The peer's role is re-read from the CURRENT verified registry for every message, so a
    /// revocation or demotion takes effect on the next message, and <see cref="OnRegistryChanged"/> closes the session
    /// the moment the peer is revoked.</item>
    /// <item>Payloads larger than <see cref="MaxFragmentBytes"/> are fragmented; a reassembled message larger than
    /// <see cref="MaxMessageBytes"/> closes the session.</item>
    /// <item><see cref="SendAsync"/> waits while the channel's buffered amount is above <see cref="HighWaterBytes"/>, so a slow
    /// reader pushes back on the sender instead of growing a buffer. Inbound queues are bounded; a peer that overruns one
    /// is closed.</item>
    /// </list>
    /// </summary>
    public sealed class SwarmSession : IDisposable
    {
        /// <summary>The bulk data channel's label.</summary>
        public const string BulkLabel = "swarm-bulk";

        /// <summary>The largest single data-channel message this session sends (well under Chrome's 256 KiB SCTP cap).</summary>
        public const int MaxFragmentBytes = 64 * 1024;

        /// <summary>The largest reassembled message accepted.</summary>
        public int MaxMessageBytes { get; init; } = 64 * 1024 * 1024;

        /// <summary>Above this buffered amount, <see cref="SendAsync"/> waits for the channel to drain.</summary>
        public long HighWaterBytes { get; init; } = 1024 * 1024;

        /// <summary>Most received messages queued PER CHANNEL before the peer is treated as overrunning.</summary>
        public const int MaxQueuedMessages = 512;

        // Envelope types below 16 are reserved for the session itself.
        private const ushort TypeFragment = 1;

        private readonly IRTCDataChannel[] _channels;
        private readonly ulong[] _sendSeq = new ulong[2];
        private readonly ulong[] _recvSeq = new ulong[2];
        private readonly SemaphoreSlim[] _sendLocks = { new(1, 1), new(1, 1) };
        private readonly Dictionary<ushort, (SwarmRole MinRole, Func<SwarmMessage, Task> Handler)> _handlers = new();
        private readonly RegistryVerifier _verifier;
        // One bounded queue, one reassembly table and one dispatch loop PER CHANNEL: a slow bulk handler (a consumer that
        // applies backpressure by handling frames synchronously) never holds up a control message such as a Cancel.
        private readonly Channel<byte[]>[] _inboxes = new Channel<byte[]>[2];
        private readonly Dictionary<string, Reassembly>[] _reassembly = { new(), new() };
        private readonly TaskCompletionSource<SwarmCloseReason> _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private Task? _pump;

        private sealed class Reassembly { public required ushort Type; public required uint Count; public uint Next; public required MemoryStream Data; }

        /// <summary>The authenticated peer's device key.</summary>
        public byte[] PeerDevicePublicKey { get; }

        /// <summary>Completes with the reason when the session closes.</summary>
        public Task<SwarmCloseReason> Closed => _closed.Task;

        /// <summary>Detail for the close, when there is any (for <see cref="SwarmCloseReason.HandlerFailed"/>, the exception).</summary>
        public string? CloseDetail { get; private set; }

        private readonly IRTCPeerConnection _pc;
        private readonly Handshake.RtcSwarmControlChannel _controlWrapper;

        private void OnConnectionState(string state)
        {
            if (state is "failed" or "closed") Close(SwarmCloseReason.ConnectionLost);
        }
        private readonly Handshake.RtcSwarmControlChannel _bulkWrapper;

        /// <summary>
        /// Creates a session for an authenticated peer over the connection's two data channels, each wrapped (and buffering)
        /// since it opened. The handshake ran on <paramref name="control"/>; call <see cref="Start"/> after registering handlers.
        /// </summary>
        public SwarmSession(byte[] peerDevicePublicKey, RegistryVerifier verifier, Handshake.RtcSwarmControlChannel control, Handshake.RtcSwarmControlChannel bulk)
        {
            PeerDevicePublicKey = (byte[])peerDevicePublicKey.Clone();
            _verifier = verifier;
            _controlWrapper = control;
            _bulkWrapper = bulk;
            _channels = new[] { control.DataChannel, bulk.DataChannel };
            // FullMode.Wait so TryWrite returns false when full (DropWrite would drop silently and return true).
            for (int i = 0; i < 2; i++) _inboxes[i] = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(MaxQueuedMessages) { FullMode = BoundedChannelFullMode.Wait, SingleReader = true });
            _channels[0].OnClose += () => Close(SwarmCloseReason.ChannelClosed);
            _channels[1].OnClose += () => Close(SwarmCloseReason.ChannelClosed);
            _pc = control.PeerConnection;
            _pc.OnConnectionStateChange += OnConnectionState;
        }

        /// <summary>
        /// Registers the handler for an application message type (16 and up). <paramref name="minimumRole"/> is required:
        /// a message of this type from a peer whose current role is lower closes the session.
        /// </summary>
        public void Register(ushort type, SwarmRole minimumRole, Func<SwarmMessage, Task> handler)
        {
            if (type < 16) throw new ArgumentOutOfRangeException(nameof(type), "Types below 16 are reserved for the session.");
            if (_pump != null) throw new InvalidOperationException("Register every handler before Start.");
            _handlers[type] = (minimumRole, handler);
        }

        /// <summary>
        /// Starts the session: takes over both channels (messages buffered since they opened come first, in order) and
        /// dispatches. Call after every handler is registered.
        /// </summary>
        public void Start()
        {
            if (_pump != null) return;
            foreach (var ch in _channels) ch.BufferedAmountLowThreshold = HighWaterBytes / 2;
            _controlWrapper.HandOff(m => Enqueue(SwarmChannelKind.Control, m));
            _bulkWrapper.HandOff(m => Enqueue(SwarmChannelKind.Bulk, m));
            _pump = Task.WhenAll(Task.Run(() => PumpAsync(SwarmChannelKind.Control)), Task.Run(() => PumpAsync(SwarmChannelKind.Bulk)));
            // The connection may already have failed before Start.
            OnConnectionState(_pc.ConnectionState);
        }

        /// <summary>Re-checks the peer against the current verified registry; closes the session if it was revoked or removed.</summary>
        public void OnRegistryChanged()
        {
            var reg = _verifier.Current;
            if (reg == null || !reg.HasRole(PeerDevicePublicKey, SwarmRole.Worker)) Close(SwarmCloseReason.Revoked);
        }

        /// <summary>
        /// Sends one message, fragmenting it when larger than <see cref="MaxFragmentBytes"/>. Waits while the channel's buffered
        /// amount is above <see cref="HighWaterBytes"/>, so the caller is slowed to the network's pace.
        /// </summary>
        public async Task SendAsync(ushort type, ReadOnlyMemory<byte> payload, SwarmChannelKind channel = SwarmChannelKind.Control, CancellationToken cancellationToken = default)
        {
            if (type < 16) throw new ArgumentOutOfRangeException(nameof(type), "Types below 16 are reserved for the session.");
            var lk = _sendLocks[(int)channel];
            await lk.WaitAsync(cancellationToken);
            try
            {
                var msgId = RandomNumberGenerator.GetBytes(16);
                if (payload.Length + 64 <= MaxFragmentBytes)
                {
                    await SendEnvelopeAsync(channel, type, msgId, payload, cancellationToken);
                    return;
                }
                var chunk = MaxFragmentBytes - 128;
                var count = (uint)((payload.Length + chunk - 1) / chunk);
                for (uint i = 0; i < count; i++)
                {
                    var part = payload.Slice((int)(i * chunk), (int)Math.Min(chunk, payload.Length - i * chunk));
                    var body = new CanonicalWriter().U16(type).U32(i).U32(count).Bytes(part.Span).ToArray();
                    await SendEnvelopeAsync(channel, TypeFragment, msgId, body, cancellationToken);
                }
            }
            finally { lk.Release(); }
        }

        private async Task SendEnvelopeAsync(SwarmChannelKind channel, ushort type, byte[] msgId, ReadOnlyMemory<byte> payload, CancellationToken ct)
        {
            if (_closed.Task.IsCompleted) throw new InvalidOperationException($"The session is closed ({_closed.Task.Result}).");
            var dc = _channels[(int)channel];
            while (dc.BufferedAmount > HighWaterBytes)
            {
                var drained = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                void OnLow() => drained.TrySetResult();
                dc.OnBufferedAmountLow += OnLow;
                try
                {
                    if (dc.BufferedAmount <= HighWaterBytes) break;
                    // The event is the fast path; the short timeout re-checks in case an event was missed.
                    await Task.WhenAny(drained.Task, Task.Delay(50, ct), _closed.Task);
                    ct.ThrowIfCancellationRequested();
                    if (_closed.Task.IsCompleted) throw new InvalidOperationException($"The session is closed ({_closed.Task.Result}).");
                }
                finally { dc.OnBufferedAmountLow -= OnLow; }
            }
            var seq = ++_sendSeq[(int)channel];
            var bytes = new CanonicalWriter().U16(type).Bytes(msgId).U64(seq).Bytes(payload.Span).ToArray();
            if (dc.ReadyState != "open") throw new InvalidOperationException($"The data channel is {dc.ReadyState}.");
            try { dc.Send(bytes); }
            catch (Exception ex) when (ex is not InvalidOperationException) { throw new InvalidOperationException($"Send failed: {ex.Message}", ex); }
        }

        private void Enqueue(SwarmChannelKind channel, byte[] message)
        {
            if (!_inboxes[(int)channel].Writer.TryWrite(message)) Close(SwarmCloseReason.Overrun);
        }

        private async Task PumpAsync(SwarmChannelKind channel)
        {
            try
            {
                await foreach (var raw in _inboxes[(int)channel].Reader.ReadAllAsync())
                {
                    if (_closed.Task.IsCompleted) return;
                    ushort type; byte[] msgId; ulong seq; byte[] payload;
                    try
                    {
                        var r = new CanonicalReader(raw, maxLength: MaxFragmentBytes);
                        type = r.U16(); msgId = r.Bytes(); seq = r.U64(); payload = r.Bytes(); r.End();
                        if (msgId.Length != 16) throw new CanonicalFormatException("MsgId is not 16 bytes.");
                    }
                    catch (CanonicalFormatException) { Close(SwarmCloseReason.Malformed); return; }

                    // Seq strictly increasing per channel: a duplicate, a replay or a reordered message closes the session.
                    if (seq <= _recvSeq[(int)channel]) { Close(SwarmCloseReason.SeqViolation); return; }
                    _recvSeq[(int)channel] = seq;

                    if (type == TypeFragment)
                    {
                        if (!TryReassemble(channel, msgId, payload, out var complete, out var realType)) return;
                        if (complete == null) continue;
                        type = realType; payload = complete;
                    }

                    if (!await DispatchAsync(new SwarmMessage(type, msgId, seq, channel, payload))) return;
                }
            }
            catch (ChannelClosedException) { }
        }

        private bool TryReassemble(SwarmChannelKind channel, byte[] msgId, byte[] body, out byte[]? complete, out ushort type)
        {
            complete = null; type = 0;
            ushort innerType; uint index, count; byte[] part;
            try { var r = new CanonicalReader(body, maxLength: MaxFragmentBytes); innerType = r.U16(); index = r.U32(); count = r.U32(); part = r.Bytes(); r.End(); }
            catch (CanonicalFormatException) { Close(SwarmCloseReason.Malformed); return false; }

            var table = _reassembly[(int)channel];
            var key = Convert.ToHexString(msgId);
            if (!table.TryGetValue(key, out var asm))
            {
                if (index != 0 || count < 2 || (long)count * (MaxFragmentBytes - 128) > (long)MaxMessageBytes + MaxFragmentBytes) { Close(SwarmCloseReason.Malformed); return false; }
                asm = new Reassembly { Type = innerType, Count = count, Data = new MemoryStream() };
                table[key] = asm;
            }
            // Fragments of one message arrive in order on one ordered channel; anything else is malformed.
            if (index != asm.Next || count != asm.Count || innerType != asm.Type) { Close(SwarmCloseReason.Malformed); return false; }
            if (asm.Data.Length + part.Length > MaxMessageBytes) { Close(SwarmCloseReason.Overrun); return false; }
            asm.Data.Write(part);
            asm.Next++;
            if (asm.Next < asm.Count) return true;
            table.Remove(key);
            complete = asm.Data.ToArray();
            type = asm.Type;
            return true;
        }

        private async Task<bool> DispatchAsync(SwarmMessage message)
        {
            if (!_handlers.TryGetValue(message.Type, out var h)) { Close(SwarmCloseReason.UnknownType); return false; }
            // The role is re-read from the CURRENT verified registry for every message.
            var reg = _verifier.Current;
            if (reg == null || !reg.HasRole(PeerDevicePublicKey, SwarmRole.Worker)) { Close(SwarmCloseReason.Revoked); return false; }
            if (!reg.HasRole(PeerDevicePublicKey, h.MinRole)) { Close(SwarmCloseReason.Unauthorized); return false; }
            try { await h.Handler(message); }
            catch (Exception ex)
            {
                // Never a silent stop: an exception that ended this loop would leave the session open but deaf (Data, 2026-11-29).
                CloseDetail = $"handler for type {message.Type} threw {ex.GetType().Name}: {ex.Message}";
                Close(SwarmCloseReason.HandlerFailed);
                return false;
            }
            return true;
        }

        /// <summary>Closes the session and both channels.</summary>
        public void Close() => Close(SwarmCloseReason.Local);

        private void Close(SwarmCloseReason reason)
        {
            if (!_closed.TrySetResult(reason)) return;
            _pc.OnConnectionStateChange -= OnConnectionState;
            foreach (var inbox in _inboxes) inbox.Writer.TryComplete();
            foreach (var ch in _channels) { try { ch.Close(); } catch { } }
        }

        /// <inheritdoc/>
        public void Dispose() => Close();
    }
}
