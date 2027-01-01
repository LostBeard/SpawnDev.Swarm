using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Threading.Channels;
using SpawnDev.RTC;
using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Registry;
using Uint8Array = SpawnDev.SpawnJS.JSObjects.Uint8Array;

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

    /// <summary>A received application message whose payload has stayed in JavaScript. The handler owns <paramref name="Payload"/> and disposes it.</summary>
    public sealed record SwarmJSMessage(ushort Type, byte[] MsgId, ulong Seq, SwarmChannelKind Channel, Uint8Array Payload);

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
        /// <summary>The peer closed its session and said so; <see cref="SwarmSession.CloseDetail"/> carries its reason.</summary>
        RemoteClosed,
        /// <summary>
        /// Nothing arrived from the peer (no heartbeat, no message, on either channel) for
        /// <see cref="SwarmSession.HeartbeatInterval"/> x <see cref="SwarmSession.MissedBeatsBeforeClose"/>. Independent of ICE: a crashed
        /// desktop peer otherwise looks connected for ~17.5 s (measured, PLAN-Swarm open item 3), which is how long a request to it
        /// would hang before it could be re-sent elsewhere (Data, 2026-11-29).
        /// </summary>
        PeerUnresponsive,
        /// <summary>
        /// One of the session's own loops (the heartbeat, or a channel's receive pump) ended with an exception;
        /// <see cref="SwarmSession.CloseDetail"/> names it. Before, such a loop died silently: a dead heartbeat loop meant a peer
        /// that vanished was never detected (Data, 2026-12-02: a session that stayed open 30 s after its peer's connection closed).
        /// </summary>
        LoopFailed,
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
    /// <item><c>SendAsync</c> waits while the channel's buffered amount is above <see cref="HighWaterBytes"/>, so the
    /// sender is slowed to the network's pace.</item>
    /// <item>Credit flow control, per channel and counted in wire frames (fragments count): a sender may have at most the
    /// receiver's <see cref="ReceiveWindowFrames"/> frames outstanding. Each side starts with <see cref="InitialCreditFrames"/>
    /// (so a peer can send before the other side calls <see cref="Start"/>), and <see cref="Start"/> grants the rest of the
    /// window. The receiver returns a frame's credit only after it is processed: a non-final fragment once reassembled, a
    /// whole message once its HANDLER RETURNS. So a slow handler slows the sender end to end, browser included, and a
    /// message larger than the window still flows. Credit frames travel on the same channel, back to the sender, outside
    /// the Seq and credit accounting. The inbound queue holds exactly one window; a peer that sends past its credit is
    /// closed with <see cref="SwarmCloseReason.Overrun"/>.</item>
    /// </list>
    /// </summary>
    public sealed class SwarmSession : IDisposable
    {
        /// <summary>The bulk data channel's label.</summary>
        public const string BulkLabel = "swarm-bulk";

        /// <summary>The largest single data-channel message this session sends (well under Chrome's 256 KiB SCTP cap).</summary>
        public const int MaxFragmentBytes = 64 * 1024;

        /// <summary>How often this side sends a heartbeat. Zero disables heartbeats and the silence check.</summary>
        public TimeSpan HeartbeatInterval { get; init; } = TimeSpan.FromSeconds(1);

        /// <summary>
        /// The session closes <see cref="SwarmCloseReason.PeerUnresponsive"/> after this many heartbeat intervals of silence. Default 6:
        /// a BACKGROUND browser tab with a live session runs 1 s timers at ~2 s with gaps up to 3.4 s (measured, PMT
        /// Bench.HiddenTabTimers, 2026-11-29), so 3 beats would drop healthy browser peers; 6 s is 1.77x the worst gap seen. Crash
        /// detection is then ~6-7 s (ICE alone: ~17.5 s). A hive with only desktop peers can set 3 for ~4 s detection.
        /// <para>Since 0.2.2 a session also answers each received heartbeat at once (an echo, from the receive event, not a timer),
        /// so a background tab that is 0.2.2 or later keeps showing life even while its own timers are throttled (worst gap
        /// between answers 2.07 s, measured 2026-11-30). The default stays 6 while 0.2.0 / 0.2.1 peers, which do not echo, may be in
        /// the hive.</para>
        /// </summary>
        public int MissedBeatsBeforeClose { get; init; } = 6;

        /// <summary>The clock for heartbeats and the silence check (monotonic timestamps only).</summary>
        public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

        // Test hook: stop sending heartbeats AND echoes (a peer that is alive at the transport level but has gone silent).
        internal bool SuppressHeartbeat { get; set; }

        // Test hook: stop only the TIMER-driven heartbeats; echoes still go out (a background browser tab whose timers are
        // throttled while its network events still run).
        internal bool SuppressHeartbeatTimer { get; set; }

        // Heartbeat echo: a heartbeat whose id starts with this byte is an answer to the peer's heartbeat and is never answered.
        // 0.2.0 / 0.2.1 peers check only the id's LENGTH, so they accept an echo as an ordinary heartbeat (and never send one).
        private const byte EchoMarker = 1;

        /// <summary>Echoes this session has sent (tests).</summary>
        internal int EchoesSent => Volatile.Read(ref _echoesSent);
        private int _echoesSent;

        // At most one echo per HeartbeatInterval / 2 (Data's review, 2026-11-30): otherwise the PEER decides how often this side
        // transmits, and an authenticated but misbehaving peer sending heartbeats at line rate would get one echo each, costing a
        // background tab CPU and battery. One echo per peer beat is all liveness needs.
        private long _lastEchoTimestamp;
        private bool _echoedOnce;

        private bool EchoAllowed()
        {
            if (_echoedOnce && TimeProvider.GetElapsedTime(_lastEchoTimestamp) < HeartbeatInterval / 2) return false;
            _echoedOnce = true;
            _lastEchoTimestamp = TimeProvider.GetTimestamp();
            return true;
        }

        /// <summary>
        /// Raised on every valid heartbeat received (an echo included), from the receive event. The coordinator runs its renew
        /// check here as well as on its tick: in a background tab the tick timer is throttled, but the peers' heartbeats keep
        /// arriving about every second.
        /// </summary>
        internal event Action? HeartbeatReceived;

        // Test hook: send one heartbeat now (a peer flooding heartbeats).
        internal bool SendHeartbeatNow() => SendHeartbeat(echo: false);

        private long _lastHeard;
        private Task? _heartbeat;

        /// <summary>The largest reassembled message accepted.</summary>
        public int MaxMessageBytes { get; init; } = 64 * 1024 * 1024;

        /// <summary>Above this buffered amount, <c>SendAsync</c> waits for the channel to drain.</summary>
        public long HighWaterBytes { get; init; } = 1024 * 1024;

        /// <summary>
        /// The credit each side assumes the other starts with, per channel, before any grant. Fixed by the protocol; it must
        /// fit the channel wrapper's pre-start buffer (<see cref="Handshake.RtcSwarmControlChannel.MaxQueuedMessages"/>).
        /// </summary>
        public const int InitialCreditFrames = 32;

        /// <summary>
        /// This side's receive window per channel, in wire frames: the most frames the peer may have outstanding, and the
        /// bound of the inbound queue. At least <see cref="InitialCreditFrames"/>. A 64 MiB message is about 1,030 frames; the
        /// window need not hold a whole message, because fragments return their credit as they are reassembled.
        /// </summary>
        public int ReceiveWindowFrames { get; init; } = 256;

        // Envelope types below 16 are reserved for the session itself.
        private const ushort TypeFragment = 1;
        private const ushort TypeCredit = 2;
        // Goodbye: the sender closed its session; the body is its SwarmCloseReason (u16). Data channels cannot be relied on to
        // carry a close: desktop SIPSorcery has no SCTP stream reset, so closing a channel there is local only.
        private const ushort TypeClose = 3;
        // Heartbeat: an envelope of type 4 with a zero MsgId, Seq 0 and an empty body, outside Seq and credit like a credit frame.
        // Sent every HeartbeatInterval on swarm-ctl; ANY frame from the peer, on either channel, counts as a sign of life.
        private const ushort TypePing = 4;
        // A peer granting more than this in total is malformed (it cannot have that many frames queued for us).
        private const long MaxCredit = 1 << 24;

        private readonly IRTCDataChannel[] _channels;
        private readonly ulong[] _sendSeq = new ulong[2];
        private readonly ulong[] _recvSeq = new ulong[2];
        private readonly SemaphoreSlim[] _sendLocks = { new(1, 1), new(1, 1) };
        private readonly Dictionary<ushort, (SwarmRole MinRole, Func<SwarmMessage, Task>? Handler, Func<SwarmJSMessage, Task>? InJS)> _handlers = new();
        private bool _anyInJS;
        // An envelope: type (2), length and MsgId (4 + 16), Seq (8), length of the payload (4), payload. In a fragment the payload is: type of the
        // message (2), index (4), count (4), length of the part (4), part. The bytes themselves always come last, so they can stay in JavaScript.
        private const int EnvelopeHead = 34;
        private const int FragmentHead = 14;
        private readonly RegistryVerifier _verifier;
        // One bounded queue, one message being put together and one dispatch loop PER CHANNEL: a slow bulk handler (a consumer that
        // applies backpressure by handling frames synchronously) never holds up a control message such as a Cancel.
        private readonly Channel<WireFrame>[] _inboxes = new Channel<WireFrame>[2];
        // One per channel: a sender finishes a message, or gives it up (its caller cancelled), before it starts the next one on that channel. So
        // whatever comes next with another MsgId means that the rest will not come, and the parts kept for it can go.
        private readonly Reassembly?[] _reassembly = new Reassembly?[2];
        internal long UnfinishedBytes(SwarmChannelKind channel) => _reassembly[(int)channel]?.Length ?? 0; // tests
        internal long SendCreditLeft(SwarmChannelKind channel) => Interlocked.Read(ref _sendCredit[(int)channel]); // tests
        // Sending: Seq assignment and dc.Send happen under the channel's wire lock, so a credit frame sent from the receive
        // side never interleaves with them. Credit the peer has granted us, and a signal replaced on every grant.
        private readonly object[] _wireLocks = { new(), new() };
        internal object ControlWireLock => _wireLocks[0]; // tests: while it is held, no control message leaves
        private readonly long[] _sendCredit = { InitialCreditFrames, InitialCreditFrames };
        private readonly TaskCompletionSource[] _creditSignal = { new(TaskCreationOptions.RunContinuationsAsynchronously), new(TaskCreationOptions.RunContinuationsAsynchronously) };
        // Receiving: credit processed but not yet returned (touched only by that channel's pump).
        private readonly int[] _pendingReturn = new int[2];
        private readonly TaskCompletionSource<SwarmCloseReason> _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private Task? _pump;

        private sealed class Reassembly { public required string Key; public required ushort Type; public required uint Count; public uint Next; public long Length; public MemoryStream? Data; public List<Uint8Array>? Parts; }

        /// <summary>The authenticated peer's device key.</summary>
        public byte[] PeerDevicePublicKey { get; }

        /// <summary>The handshake version the peer announced (0 when not known): which messages it understands.</summary>
        public ushort PeerVersion { get; init; }

        /// <summary>True when a handler is registered for <paramref name="type"/>.</summary>
        public bool HasHandler(ushort type) => _handlers.ContainsKey(type);

        /// <summary>Completes with the reason when the session closes.</summary>
        public Task<SwarmCloseReason> Closed => _closed.Task;

        /// <summary>
        /// Completes after <see cref="Closed"/>, once the connection can be closed: the peer has the goodbye, or there was none to send, or the
        /// peer has not taken it in time. Closing a connection discards what the peer has not received yet, the goodbye included.
        /// </summary>
        internal Task Finished => _finished.Task;
        private readonly TaskCompletionSource _finished = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _peerSaidGoodbye = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Detail for the close, when there is any (for <see cref="SwarmCloseReason.HandlerFailed"/>, the exception).</summary>
        public string? CloseDetail { get; private set; }

        /// <summary>
        /// How this session's data travels: the ICE candidate pair in use, direct or through a TURN relay. Null when the connection
        /// has no selected pair (not connected yet, or closed).
        /// </summary>
        public Task<RTCSelectedRoute?> GetSelectedRouteAsync() => _pc.GetSelectedRouteAsync();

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
            _channels[0].OnClose += () => Close(SwarmCloseReason.ChannelClosed);
            _channels[1].OnClose += OnBulkClosed;
            _pc = control.PeerConnection;
            _pc.OnConnectionStateChange += OnConnectionState;
        }

        /// <summary>The first envelope type an application may use. Types below 16 belong to the session, 16 to 255 to Swarm's own services (such as <see cref="Coordination.SwarmCoordinator.LeaseType"/>).</summary>
        public const ushort FirstApplicationType = 256;

        /// <summary>
        /// Registers the handler for an application message type (<see cref="FirstApplicationType"/> and up).
        /// <paramref name="minimumRole"/> is required: a message of this type from a peer whose current role is lower closes
        /// the session.
        /// </summary>
        public void Register(ushort type, SwarmRole minimumRole, Func<SwarmMessage, Task> handler)
        {
            if (type < FirstApplicationType) throw new ArgumentOutOfRangeException(nameof(type), $"Types below {FirstApplicationType} are reserved for the session and Swarm's services.");
            RegisterCore(type, minimumRole, handler);
        }

        /// <summary>
        /// Browser only: like <see cref="Register"/>, for messages whose payload stays in JavaScript, such as a picture or a sound. The peer may
        /// send it from desktop or browser, with any of the <c>SendAsync</c> calls. The handler owns the payload and disposes it.
        /// </summary>
        /// <exception cref="PlatformNotSupportedException">On desktop, where there is no JavaScript: use <see cref="Register"/>.</exception>
        public void RegisterInJS(ushort type, SwarmRole minimumRole, Func<SwarmJSMessage, Task> handler)
        {
            if (type < FirstApplicationType) throw new ArgumentOutOfRangeException(nameof(type), $"Types below {FirstApplicationType} are reserved for the session and Swarm's services.");
            if (!OperatingSystem.IsBrowser()) throw new PlatformNotSupportedException("RegisterInJS needs a browser; use Register on desktop.");
            RegisterCore(type, minimumRole, null, handler);
            _anyInJS = true;
        }

        // Swarm's own services (types 16 to 255). The minimum role comes from the one table, SwarmServiceTypes.MinimumRole:
        // a service type without a row cannot be registered.
        internal void RegisterService(ushort type, Func<SwarmMessage, Task> handler)
        {
            if (type < 16 || type >= FirstApplicationType) throw new ArgumentOutOfRangeException(nameof(type));
            if (!SwarmServiceTypes.MinimumRole.TryGetValue(type, out var minimumRole))
                throw new InvalidOperationException($"Service type {type} has no row in SwarmServiceTypes.MinimumRole.");
            RegisterCore(type, minimumRole, handler);
        }

        private readonly List<(ushort First, ushort Last)> _reserved = new();
        private long _ignored;

        /// <summary>
        /// Reserves an application type range (forward compatibility, Data and Seven 2026-11-30): a message whose type lies in a reserved
        /// range but has no handler is DROPPED and counted in <see cref="IgnoredMessages"/>, instead of closing the session, so a newer
        /// peer can add message types an older one does not know. The sender must still be a current member. Registered types in the
        /// range behave as usual; unknown types outside every reserved range still close the session. Call before <see cref="Start"/>.
        /// Each consumer reserves its own range: SpawnDev.AI 0x100-0x1FF, SpawnGen 0x200-0x2FF, Swarm's benches and demos
        /// 0x300-0x3FF, SpawnDev.Hive 0x400-0x4FF, BrainSpawn 0x500-0x5FF. An app of your own is free to use any that its hive does not.
        /// </summary>
        public void ReserveRange(ushort first, ushort last)
        {
            if (first < FirstApplicationType) throw new ArgumentOutOfRangeException(nameof(first), $"Only application types ({FirstApplicationType} and up) can be reserved.");
            if (last < first) throw new ArgumentOutOfRangeException(nameof(last));
            if (_pump != null) throw new InvalidOperationException("Reserve ranges before Start.");
            _reserved.Add((first, last));
        }

        /// <summary>Messages dropped because their type was unregistered inside a reserved range.</summary>
        public long IgnoredMessages => Interlocked.Read(ref _ignored);

        private void RegisterCore(ushort type, SwarmRole minimumRole, Func<SwarmMessage, Task>? handler, Func<SwarmJSMessage, Task>? inJS = null)
        {
            if (_pump != null) throw new InvalidOperationException("Register every handler before Start.");
            if (_handlers.ContainsKey(type)) throw new InvalidOperationException($"Type {type} already has a handler.");
            _handlers[type] = (minimumRole, handler, inJS);
        }

        /// <summary>
        /// Starts the session: takes over both channels (messages buffered since they opened come first, in order) and
        /// dispatches. Call after every handler is registered.
        /// </summary>
        public void Start()
        {
            if (_pump != null) return;
            if (ReceiveWindowFrames < InitialCreditFrames) throw new InvalidOperationException($"ReceiveWindowFrames must be at least {InitialCreditFrames}.");
            // The queue holds exactly one window (created here, after init properties are set). FullMode.Wait so TryWrite
            // returns false when full (DropWrite would drop silently and return true).
            for (int i = 0; i < 2; i++) _inboxes[i] = Channel.CreateBounded<WireFrame>(new BoundedChannelOptions(ReceiveWindowFrames) { FullMode = BoundedChannelFullMode.Wait, SingleReader = true });
            foreach (var ch in _channels) ch.BufferedAmountLowThreshold = HighWaterBytes / 2;
            _controlWrapper.HandOffFrames(m => Enqueue(SwarmChannelKind.Control, m));
            _bulkWrapper.HandOffFrames(m => Enqueue(SwarmChannelKind.Bulk, m));
            Volatile.Write(ref _lastHeard, TimeProvider.GetTimestamp());
            _pump = Task.WhenAll(Observed(Task.Run(() => PumpAsync(SwarmChannelKind.Control)), "the control channel's receive pump"),
                Observed(Task.Run(() => PumpAsync(SwarmChannelKind.Bulk)), "the bulk channel's receive pump"));
            if (HeartbeatInterval > TimeSpan.Zero)
            {
                if (MissedBeatsBeforeClose < 2) throw new InvalidOperationException("MissedBeatsBeforeClose must be at least 2.");
                _heartbeat = Observed(Task.Run(HeartbeatLoopAsync), "the heartbeat loop");
            }
            // Open the rest of the window.
            if (ReceiveWindowFrames > InitialCreditFrames)
            {
                SendCredit(SwarmChannelKind.Control, ReceiveWindowFrames - InitialCreditFrames);
                SendCredit(SwarmChannelKind.Bulk, ReceiveWindowFrames - InitialCreditFrames);
            }
            // The connection may already have failed before Start.
            OnConnectionState(_pc.ConnectionState);
        }

        /// <summary>What the peer knew of the hive when its handshake ended; null when the session's channel ran none.</summary>
        internal PeerKnowledge? PeerKnows => _controlWrapper.PeerKnows;

        /// <summary>
        /// Re-checks the peer against the current verified registry; closes the session if it was revoked or removed. <see cref="SwarmConnector"/>
        /// does this for its sessions. If you create sessions yourself, call it after every adopted registry and once after the handshake: one
        /// may have been adopted while it ran.
        /// </summary>
        public void OnRegistryChanged()
        {
            var reg = _verifier.Current;
            if (reg == null || !reg.HasRole(PeerDevicePublicKey, SwarmRole.Worker)) Close(SwarmCloseReason.Revoked);
        }

        /// <summary>
        /// Sends one message, fragmenting it when larger than <see cref="MaxFragmentBytes"/>. Waits while the channel's buffered
        /// amount is above <see cref="HighWaterBytes"/>, so the caller is slowed to the network's pace.
        /// </summary>
        public Task SendAsync(ushort type, ReadOnlyMemory<byte> payload, SwarmChannelKind channel = SwarmChannelKind.Control, CancellationToken cancellationToken = default)
        {
            if (type < FirstApplicationType) throw new ArgumentOutOfRangeException(nameof(type), $"Types below {FirstApplicationType} are reserved for the session and Swarm's services.");
            return SendCoreAsync(type, payload, null, channel, cancellationToken);
        }

        /// <summary>
        /// Browser only: sends bytes that are in JavaScript, without taking them into .NET's memory. The array stays the caller's and is not
        /// changed; a view is sent as the bytes it covers. Do not change it before the task ends. The peer cannot tell the two ways apart.
        /// </summary>
        /// <exception cref="PlatformNotSupportedException">On desktop, where there is no JavaScript.</exception>
        public Task SendAsync(ushort type, Uint8Array payload, SwarmChannelKind channel = SwarmChannelKind.Control, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(payload);
            if (type < FirstApplicationType) throw new ArgumentOutOfRangeException(nameof(type), $"Types below {FirstApplicationType} are reserved for the session and Swarm's services.");
            if (!OperatingSystem.IsBrowser()) throw new PlatformNotSupportedException("A Uint8Array needs a browser; send bytes on desktop.");
            return SendCoreAsync(type, default, payload, channel, cancellationToken);
        }

        // Swarm's own services (types 16 to 255).
        internal Task SendServiceAsync(ushort type, ReadOnlyMemory<byte> payload, SwarmChannelKind channel, CancellationToken cancellationToken = default)
        {
            if (type < 16 || type >= FirstApplicationType) throw new ArgumentOutOfRangeException(nameof(type));
            return SendCoreAsync(type, payload, null, channel, cancellationToken);
        }

        // The payload is in one place or the other: inJS, or payload when that is null.
        private async Task SendCoreAsync(ushort type, ReadOnlyMemory<byte> payload, Uint8Array? inJS, SwarmChannelKind channel, CancellationToken cancellationToken)
        {
            var lk = _sendLocks[(int)channel];
            await lk.WaitAsync(cancellationToken);
            try
            {
                var msgId = RandomNumberGenerator.GetBytes(16);
                var length = inJS == null ? payload.Length : checked((int)inJS.Length);
                if (length + 64 <= MaxFragmentBytes)
                {
                    await SendEnvelopeAsync(channel, type, msgId, payload, inJS, cancellationToken);
                    return;
                }
                var chunk = MaxFragmentBytes - 128;
                var count = (uint)((length + chunk - 1) / chunk);
                for (uint i = 0; i < count; i++)
                {
                    var (start, size) = ((int)(i * chunk), (int)Math.Min(chunk, length - i * chunk));
                    var head = new CanonicalWriter().U16(type).U32(i).U32(count);
                    if (inJS == null)
                    {
                        await SendEnvelopeAsync(channel, TypeFragment, msgId, head.Bytes(payload.Span.Slice(start, size)).ToArray(), null, cancellationToken);
                        continue;
                    }
                    using var part = inJS.SubArray(start, start + size);
                    await SendEnvelopeAsync(channel, TypeFragment, msgId, head.U32((uint)size).ToArray(), part, cancellationToken);
                }
            }
            finally { lk.Release(); }
        }

        // The envelope's payload is payload, followed by the bytes in JavaScript when there are any.
        private async Task SendEnvelopeAsync(SwarmChannelKind channel, ushort type, byte[] msgId, ReadOnlyMemory<byte> payload, Uint8Array? inJS, CancellationToken ct)
        {
            ThrowIfStopped();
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
                    await Task.WhenAny(drained.Task, Task.Delay(50, ct), _closed.Task, _stopping.Task);
                    ct.ThrowIfCancellationRequested();
                    ThrowIfStopped();
                }
                finally { dc.OnBufferedAmountLow -= OnLow; }
            }
            // Credit: wait until the receiver has room for one more frame. Only this channel's send lock holder takes credit,
            // so the check and the decrement below cannot race another sender.
            var ch = (int)channel;
            while (Interlocked.Read(ref _sendCredit[ch]) <= 0)
            {
                var signal = Volatile.Read(ref _creditSignal[ch]);
                if (Interlocked.Read(ref _sendCredit[ch]) > 0) break;
                await Task.WhenAny(signal.Task, _closed.Task, _stopping.Task).WaitAsync(ct);
                ThrowIfStopped();
            }
            lock (_wireLocks[ch])
            {
                ThrowIfStopped();
                var seq = ++_sendSeq[ch];
                if (dc.ReadyState != "open") throw new InvalidOperationException($"The data channel is {dc.ReadyState}.");
                try
                {
                    if (inJS == null) dc.Send(new CanonicalWriter().U16(type).Bytes(msgId).U64(seq).Bytes(payload.Span).ToArray());
                    else
                    {
                        var rest = (int)inJS.Length;
                        byte[] head = [.. new CanonicalWriter().U16(type).Bytes(msgId).U64(seq).U32((uint)(payload.Length + rest)).ToArray(), .. payload.Span];
                        using var frame = new Uint8Array(head.Length + rest);
                        frame.Set(head);
                        frame.Set(inJS, head.Length);
                        dc.Send(frame);
                    }
                }
                catch (Exception ex) when (ex is not InvalidOperationException) { throw new InvalidOperationException($"Send failed: {ex.Message}", ex); }
                Interlocked.Decrement(ref _sendCredit[ch]);
            }
        }

        // A credit frame: an envelope of type 2 with a zero MsgId and Seq 0 (outside the Seq order: it is applied on arrival,
        // not queued, so a busy pump cannot hold back the credit its own handler's sends are waiting for).
        private void SendCredit(SwarmChannelKind channel, int frames)
        {
            var bytes = new CanonicalWriter().U16(TypeCredit).Bytes(new byte[16]).U64(0).Bytes(new CanonicalWriter().U32((uint)frames).ToArray()).ToArray();
            lock (_wireLocks[(int)channel])
            {
                if (_closed.Task.IsCompleted) return;
                try { _channels[(int)channel].Send(bytes); } catch { }
            }
        }

        // Called by the channel's pump once a frame is fully processed; returns credit in batches of a quarter window.
        private void ReturnCredit(SwarmChannelKind channel)
        {
            var ch = (int)channel;
            if (++_pendingReturn[ch] < Math.Max(1, ReceiveWindowFrames / 4)) return;
            var n = _pendingReturn[ch];
            _pendingReturn[ch] = 0;
            SendCredit(channel, n);
        }

        // A loop that ends with an exception closes the session (LoopFailed, CloseDetail names it) instead of dying unseen.
        // Returns the loop itself (the continuation is only for its fault).
        private Task Observed(Task loop, string what)
        {
            _ = loop.ContinueWith(t =>
            {
                var ex = t.Exception!.GetBaseException();
                CloseDetail = $"{what} failed: {ex.GetType().Name}: {ex.Message}";
                Close(SwarmCloseReason.LoopFailed);
            }, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
            return loop;
        }

        /// <summary>Tests only: the heartbeat loop throws on its next round, as an unexpected failure would.</summary>
        internal bool ThrowInHeartbeatForTest { get; set; }

        private async Task HeartbeatLoopAsync()
        {
            var silence = HeartbeatInterval * MissedBeatsBeforeClose;
            long stalledSince = -1; // the last sign of life before a stall of this device
            while (!_closed.Task.IsCompleted)
            {
                var began = TimeProvider.GetTimestamp();
                await Task.WhenAny(Task.Delay(HeartbeatInterval, TimeProvider), _closed.Task);
                if (_closed.Task.IsCompleted) return;
                if (ThrowInHeartbeatForTest) throw new InvalidOperationException("test: heartbeat loop failure");
                if (!SuppressHeartbeat && !SuppressHeartbeatTimer) SendHeartbeat(echo: false);
                var heard = Volatile.Read(ref _lastHeard);
                if (TimeProvider.GetElapsedTime(heard) > silence)
                {
                    // This device stood still itself (a page busy with other work): what the peer sent meanwhile is waiting. One more round
                    // to take it in, and only one, for a timer that is always late must not keep a dead peer.
                    if (heard != stalledSince && TimeProvider.GetElapsedTime(began) > HeartbeatInterval * 2) { stalledSince = heard; continue; }
                    CloseDetail = $"nothing from the peer for {silence.TotalMilliseconds:0} ms";
                    Close(SwarmCloseReason.PeerUnresponsive);
                    return;
                }
            }
        }

        private int _asking;

        /// <summary>
        /// Somebody who is not this peer says that it has gone (the tracker, when the peer's page was closed). The peer is asked, and for the next four
        /// heartbeat intervals the session closes after two of silence and not after <see cref="MissedBeatsBeforeClose"/>. A peer that is there answers.
        /// </summary>
        internal void PeerMayBeGone()
        {
            if (_closed.Task.IsCompleted || HeartbeatInterval <= TimeSpan.Zero || Interlocked.Exchange(ref _asking, 1) == 1) return;
            _ = Observed(Task.Run(AskAsync), "asking a peer that may be gone");
        }

        private async Task AskAsync()
        {
            try
            {
                var limit = HeartbeatInterval * 2;
                if (limit >= HeartbeatInterval * MissedBeatsBeforeClose) return;
                var asked = TimeProvider.GetTimestamp();
                SendHeartbeat(echo: false);
                while (TimeProvider.GetElapsedTime(asked) < HeartbeatInterval * 4)
                {
                    var step = TimeProvider.GetTimestamp();
                    await Task.WhenAny(Task.Delay(HeartbeatInterval / 4, TimeProvider), _closed.Task);
                    if (_closed.Task.IsCompleted) return;
                    // This device stood still itself: what came meanwhile is waiting. The heartbeat loop goes on with its own limit.
                    if (TimeProvider.GetElapsedTime(step) > HeartbeatInterval) return;
                    if (TimeProvider.GetElapsedTime(asked) < HeartbeatInterval || TimeProvider.GetElapsedTime(Volatile.Read(ref _lastHeard)) < limit) continue;
                    CloseDetail = $"the tracker lost the peer, and nothing came from it for {limit.TotalMilliseconds:0} ms";
                    Close(SwarmCloseReason.PeerUnresponsive);
                    return;
                }
            }
            finally { Volatile.Write(ref _asking, 0); }
        }

        private bool SendHeartbeat(bool echo)
        {
            var id = new byte[16];
            if (echo) id[0] = EchoMarker;
            var ping = new CanonicalWriter().U16(TypePing).Bytes(id).U64(0).Bytes(Array.Empty<byte>()).ToArray();
            lock (_wireLocks[0])
            {
                try
                {
                    if (_closed.Task.IsCompleted || _channels[0].ReadyState != "open") return false;
                    _channels[0].Send(ping);
                    return true;
                }
                catch { return false; }
            }
        }

        private void Enqueue(SwarmChannelKind channel, WireFrame frame)
        {
            // Any frame at all is a sign of life (heavy bulk traffic or a slow handler never trips the silence check).
            Volatile.Write(ref _lastHeard, TimeProvider.GetTimestamp());
            if (!StaysInJS(frame))
            {
                var message = frame.TakeBytes();
                if (HandleAtOnce(channel, message)) return;
                frame = new WireFrame(message);
            }
            // A full queue means the peer sent past its credit.
            if (!_inboxes[(int)channel].Writer.TryWrite(frame)) { frame.Dispose(); Close(SwarmCloseReason.Overrun); }
        }

        // The type of a message, or of the message that a fragment is a part of, decides where its bytes go.
        private bool StaysInJS(WireFrame frame)
        {
            if (!_anyInJS || !frame.InJS) return false;
            var head = frame.Head(EnvelopeHead + FragmentHead);
            var at = head.Length >= 2 && BinaryPrimitives.ReadUInt16LittleEndian(head) == TypeFragment ? EnvelopeHead : 0;
            return head.Length >= at + 2 && _handlers.TryGetValue(BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(at)), out var h) && h.InJS != null;
        }

        // Heartbeats, goodbyes and credit do not wait in the queue. True when the frame was one of them.
        private bool HandleAtOnce(SwarmChannelKind channel, byte[] message)
        {
            if (message.Length >= 2 && BinaryPrimitives.ReadUInt16LittleEndian(message) == TypePing)
            {
                try
                {
                    var r = new CanonicalReader(message, maxLength: 64);
                    r.U16(); var id = r.Bytes(); var seq = r.U64(); var body = r.Bytes(); r.End();
                    if (id.Length != 16 || seq != 0 || body.Length != 0) throw new CanonicalFormatException("Bad heartbeat frame.");
                    // Answer the peer's heartbeat at once, from this receive event rather than a timer: a background browser tab
                    // throttles its timers (worst 1 s-timer gap 2.97 s, PMT Bench.HiddenTabTimers 2026-11-30) but still handles
                    // network events promptly (worst gap between its answers 2.07 s), so the peer keeps hearing it.
                    if (id[0] != EchoMarker && !SuppressHeartbeat && EchoAllowed() && SendHeartbeat(echo: true)) Interlocked.Increment(ref _echoesSent);
                    try { HeartbeatReceived?.Invoke(); } catch { }
                }
                catch (CanonicalFormatException) { Close(SwarmCloseReason.Malformed); }
                return true;
            }
            if (message.Length >= 2 && BinaryPrimitives.ReadUInt16LittleEndian(message) == TypeClose)
            {
                ushort why;
                try
                {
                    var r = new CanonicalReader(message, maxLength: 64);
                    r.U16(); var id = r.Bytes(); var seq = r.U64(); var body = r.Bytes(); r.End();
                    var b = new CanonicalReader(body, maxLength: 8); why = b.U16(); b.End();
                    if (id.Length != 16 || seq != 0) throw new CanonicalFormatException("Bad close frame.");
                }
                catch (CanonicalFormatException) { Close(SwarmCloseReason.Malformed); return true; }
                _peerSaidGoodbye.TrySetResult();
                if (_closed.Task.IsCompleted) return true; // both sides closed: this one keeps its own reason
                CloseDetail = $"peer closed: {(Enum.IsDefined(typeof(SwarmCloseReason), (int)why) ? ((SwarmCloseReason)why).ToString() : why.ToString())}";
                Close(SwarmCloseReason.RemoteClosed);
                return true;
            }
            if (message.Length >= 2 && BinaryPrimitives.ReadUInt16LittleEndian(message) == TypeCredit)
            {
                uint grant;
                try
                {
                    var r = new CanonicalReader(message, maxLength: 64);
                    r.U16(); var id = r.Bytes(); var seq = r.U64(); var body = r.Bytes(); r.End();
                    var b = new CanonicalReader(body, maxLength: 8); grant = b.U32(); b.End();
                    if (id.Length != 16 || seq != 0 || grant == 0) throw new CanonicalFormatException("Bad credit frame.");
                }
                catch (CanonicalFormatException) { Close(SwarmCloseReason.Malformed); return true; }
                var ch = (int)channel;
                if (Interlocked.Add(ref _sendCredit[ch], grant) > MaxCredit) { Close(SwarmCloseReason.Malformed); return true; }
                Interlocked.Exchange(ref _creditSignal[ch], new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).TrySetResult();
                return true;
            }
            return false;
        }

        private async Task PumpAsync(SwarmChannelKind channel)
        {
            try
            {
                await foreach (var frame in _inboxes[(int)channel].Reader.ReadAllAsync())
                {
                    using var _ = frame;
                    if (_closed.Task.IsCompleted) return;
                    if (frame.InJS)
                    {
                        if (!await HandleInJSAsync(channel, frame)) return;
                        ReturnCredit(channel);
                        continue;
                    }
                    var raw = frame.TakeBytes();
                    ushort type; byte[] msgId; ulong seq; byte[] payload;
                    try
                    {
                        var r = new CanonicalReader(raw, maxLength: MaxFragmentBytes);
                        type = r.U16(); msgId = r.Bytes(); seq = r.U64(); payload = r.Bytes(); r.End();
                        if (msgId.Length != 16) throw new CanonicalFormatException("MsgId is not 16 bytes.");
                    }
                    catch (CanonicalFormatException) { Close(SwarmCloseReason.Malformed); return; }

                    // Seq strictly increasing per channel: a duplicate, a replay or a reordered message closes the session.
                    if (!TakeSeq(channel, seq)) return;

                    if (type == TypeFragment)
                    {
                        if (!TryReassemble(channel, msgId, payload, out var complete, out var realType)) return;
                        if (complete == null) { ReturnCredit(channel); continue; }
                        type = realType; payload = complete;
                    }
                    else GiveUp(channel);

                    if (!await DispatchAsync(new SwarmMessage(type, msgId, seq, channel, payload))) return;
                    // The handler has returned: only now does this frame's credit go back to the sender.
                    ReturnCredit(channel);
                }
            }
            catch (ChannelClosedException) { }
            finally
            {
                // What the close left behind in JavaScript.
                while (_inboxes[(int)channel].Reader.TryRead(out var left)) left.Dispose();
                GiveUp(channel);
            }
        }

        private bool TakeSeq(SwarmChannelKind channel, ulong seq)
        {
            if (seq <= _recvSeq[(int)channel]) { Close(SwarmCloseReason.SeqViolation); return false; }
            _recvSeq[(int)channel] = seq;
            return true;
        }

        // A frame whose payload stays in JavaScript: only its head is read here, and checked as strictly as the others are.
        private async Task<bool> HandleInJSAsync(SwarmChannelKind channel, WireFrame frame)
        {
            ushort type, inner = 0; byte[] msgId; ulong seq; uint index = 0, count = 0;
            var rest = frame.Length - EnvelopeHead;
            try
            {
                var r = new CanonicalReader(frame.Head(EnvelopeHead + FragmentHead), maxLength: MaxFragmentBytes);
                type = r.U16(); msgId = r.Bytes(); seq = r.U64();
                if (msgId.Length != 16 || r.U32() != rest || rest > MaxFragmentBytes) throw new CanonicalFormatException("Bad envelope.");
                if (type == TypeFragment)
                {
                    inner = r.U16(); index = r.U32(); count = r.U32(); rest -= FragmentHead;
                    if (r.U32() != rest) throw new CanonicalFormatException("Bad fragment.");
                }
            }
            catch (CanonicalFormatException) { Close(SwarmCloseReason.Malformed); return false; }
            if (!TakeSeq(channel, seq)) return false;

            Uint8Array payload;
            using (var bytes = frame.View(frame.Length - rest))
            {
                if (type != TypeFragment) { GiveUp(channel); payload = bytes.Slice(); }
                else
                {
                    if (NextPart(channel, msgId, inner, index, count, rest) is not { } asm) return false;
                    (asm.Parts ??= new()).Add(bytes.SubArray());
                    if (asm.Next < asm.Count) return true;
                    type = asm.Type;
                    payload = new Uint8Array(asm.Length);
                    long at = 0;
                    foreach (var part in asm.Parts) using (part) { payload.Set(part, at); at += part.Length; }
                }
            }
            return await DispatchAsync(new SwarmMessage(type, msgId, seq, channel, Array.Empty<byte>()), payload);
        }

        private bool TryReassemble(SwarmChannelKind channel, byte[] msgId, byte[] body, out byte[]? complete, out ushort type)
        {
            complete = null; type = 0;
            ushort innerType; uint index, count; byte[] part;
            try { var r = new CanonicalReader(body, maxLength: MaxFragmentBytes); innerType = r.U16(); index = r.U32(); count = r.U32(); part = r.Bytes(); r.End(); }
            catch (CanonicalFormatException) { Close(SwarmCloseReason.Malformed); return false; }

            if (NextPart(channel, msgId, innerType, index, count, part.Length) is not { } asm) return false;
            (asm.Data ??= new()).Write(part);
            if (asm.Next < asm.Count) return true;
            complete = asm.Data.ToArray();
            type = asm.Type;
            return true;
        }

        // The message being put together, if any, will not be finished.
        private void GiveUp(SwarmChannelKind channel)
        {
            _reassembly[(int)channel]?.Parts?.ForEach(part => part.Dispose());
            _reassembly[(int)channel] = null;
        }

        // The message that this fragment is the next part of, already counted; null when it is not (the session is closed then).
        private Reassembly? NextPart(SwarmChannelKind channel, byte[] msgId, ushort innerType, uint index, uint count, int length)
        {
            var key = Convert.ToHexString(msgId);
            var asm = _reassembly[(int)channel];
            if (asm?.Key != key)
            {
                if (index != 0 || count < 2 || (long)count * (MaxFragmentBytes - 128) > (long)MaxMessageBytes + MaxFragmentBytes) { Close(SwarmCloseReason.Malformed); return null; }
                GiveUp(channel);
                _reassembly[(int)channel] = asm = new Reassembly { Key = key, Type = innerType, Count = count };
            }
            // Fragments of one message arrive in order on one ordered channel; anything else is malformed.
            if (index != asm!.Next || count != asm.Count || innerType != asm.Type) { Close(SwarmCloseReason.Malformed); return null; }
            if (asm.Length + length > MaxMessageBytes) { Close(SwarmCloseReason.Overrun); return null; }
            asm.Length += length;
            if (++asm.Next == asm.Count) _reassembly[(int)channel] = null; // complete: the parts are the caller's
            return asm;
        }

        // inJS: the payload, for a type registered with RegisterInJS. It is the handler's from its call on.
        private async Task<bool> DispatchAsync(SwarmMessage message, Uint8Array? inJS = null)
        {
            var given = false;
            try { return await DispatchAsync(message, () => { given = true; return inJS!; }); }
            finally { if (!given) inJS?.Dispose(); }
        }

        private async Task<bool> DispatchAsync(SwarmMessage message, Func<Uint8Array> takeInJS)
        {
            // The role is re-read from the CURRENT verified registry for every message.
            var reg = _verifier.Current;
            if (!_handlers.TryGetValue(message.Type, out var h))
            {
                var reserved = false;
                foreach (var (first, last) in _reserved) if (message.Type >= first && message.Type <= last) { reserved = true; break; }
                if (!reserved) { Close(SwarmCloseReason.UnknownType); return false; }
                if (reg == null || !reg.HasRole(PeerDevicePublicKey, SwarmRole.Worker)) { Close(SwarmCloseReason.Revoked); return false; }
                Interlocked.Increment(ref _ignored);
                return true;
            }
            if (reg == null || !reg.HasRole(PeerDevicePublicKey, SwarmRole.Worker)) { Close(SwarmCloseReason.Revoked); return false; }
            if (!reg.HasRole(PeerDevicePublicKey, h.MinRole)) { Close(SwarmCloseReason.Unauthorized); return false; }
            try { await (h.InJS != null ? h.InJS(new SwarmJSMessage(message.Type, message.MsgId, message.Seq, message.Channel, takeInJS())) : h.Handler!(message)); }
            catch (Exception ex)
            {
                // Never a silent stop: an exception that ended this loop would leave the session open but deaf (Data, 2026-11-29).
                CloseDetail = $"handler for type {message.Type} threw {ex.GetType().Name}: {ex.Message}";
                Close(SwarmCloseReason.HandlerFailed);
                return false;
            }
            return true;
        }

        /// <summary>
        /// How long, after the BULK channel closes while the control channel is still open, the session waits for the peer's goodbye
        /// before settling on <see cref="SwarmCloseReason.ChannelClosed"/>. A peer closing its session sends its goodbye on the control
        /// channel and then closes both, and the two are separate SCTP streams with no order between them, so the bulk channel's
        /// close can be handled first; the goodbye then still arrives and the reason is <see cref="SwarmCloseReason.RemoteClosed"/>
        /// (Data's hive-m1-test saw ChannelClosed for a host that closed). Only the REASON waits: sends fail at once (Data).
        /// </summary>
        public TimeSpan ChannelCloseGrace { get; init; } = TimeSpan.FromMilliseconds(500);

        // Set when the session stops sending: at its close, or when the bulk channel closed and the reason is still settling.
        private readonly TaskCompletionSource _stopping = new(TaskCreationOptions.RunContinuationsAsynchronously);

        private void OnBulkClosed()
        {
            if (_closed.Task.IsCompleted) return;
            if (_channels[0].ReadyState != "open") { Close(SwarmCloseReason.ChannelClosed); return; }
            Stop();
            _ = Task.Delay(ChannelCloseGrace).ContinueWith(_ => Close(SwarmCloseReason.ChannelClosed), TaskScheduler.Default);
        }

        // Stops sending now: every send fails, and a sender waiting for credit or for the buffer to drain wakes and fails.
        private void Stop()
        {
            if (!_stopping.TrySetResult()) return;
            foreach (var s in _creditSignal) s.TrySetResult();
        }

        private void ThrowIfStopped()
        {
            if (_closed.Task.IsCompleted) throw new InvalidOperationException($"The session is closed ({_closed.Task.Result}).");
            if (_stopping.Task.IsCompleted) throw new InvalidOperationException("The session is closing: a data channel closed.");
        }

        /// <summary>
        /// Tests only: closes this side's bulk channel, so its close event fires here as it does when the peer's close reaches the
        /// bulk stream first (desktop channel closes are local only, so the peer cannot be made to do it on both lanes).
        /// </summary>
        internal void CloseBulkChannelForTest()
        {
            try { _channels[1].Close(); } catch { }
        }

        /// <summary>Closes the session at once; both channels follow when the peer has the goodbye, after 5 s at most on a link that moves.</summary>
        public void Close() => Close(SwarmCloseReason.Local);

        private void Close(SwarmCloseReason reason)
        {
            if (!_closed.TrySetResult(reason)) return;
            _stopping.TrySetResult();
            _pc.OnConnectionStateChange -= OnConnectionState;
            // Tell the peer, unless it already knows or cannot hear: its own goodbye, a dead connection, or a closed channel.
            var told = false;
            if (reason is not (SwarmCloseReason.RemoteClosed or SwarmCloseReason.ConnectionLost or SwarmCloseReason.ChannelClosed or SwarmCloseReason.PeerUnresponsive))
            {
                var bye = new CanonicalWriter().U16(TypeClose).Bytes(new byte[16]).U64(0).Bytes(new CanonicalWriter().U16((ushort)reason).ToArray()).ToArray();
                lock (_wireLocks[0])
                {
                    try { if (_channels[0].ReadyState == "open") { _channels[0].Send(bye); told = true; } } catch { }
                }
            }
            foreach (var inbox in _inboxes) inbox?.Writer.TryComplete();
            // Wake a sender waiting for credit (it sees the close).
            foreach (var s in _creditSignal) s.TrySetResult();
            _ = FinishAsync(told);
        }

        // The peer closes when it has read the goodbye, so it goes first (see RtcSwarmControlChannel). When both sides close at once, neither
        // would: then the peer's goodbye is the sign that it needs nothing more from here.
        private async Task FinishAsync(bool told)
        {
            try { if (told) await _controlWrapper.WaitForPeerAsync(_peerSaidGoodbye.Task); } catch { }
            foreach (var ch in _channels) { try { ch.Close(); } catch { } }
            _finished.TrySetResult();
        }

        /// <inheritdoc/>
        public void Dispose() => Close();
    }
}
