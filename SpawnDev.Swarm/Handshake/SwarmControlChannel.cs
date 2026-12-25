using System.Threading.Channels;
using SpawnDev.RTC;
using SpawnDev.Swarm.Transport;
using ArrayBuffer = SpawnDev.SpawnJS.JSObjects.ArrayBuffer;

namespace SpawnDev.Swarm.Handshake
{
    /// <summary>
    /// The control channel a handshake runs on: whole messages in and out, plus the DTLS fingerprints of the connection
    /// that carries it. The production implementation is <see cref="RtcSwarmControlChannel"/> over an RTC data channel
    /// named <c>swarm-ctl</c>; tests drive the same interface over real RTC connections.
    /// </summary>
    public interface ISwarmControlChannel
    {
        /// <summary>Sends one message.</summary>
        void Send(byte[] message);

        /// <summary>Waits for the next message.</summary>
        ValueTask<byte[]> ReceiveAsync(CancellationToken cancellationToken);

        /// <summary>The DTLS fingerprints the DTLS layer verified for this connection, or null if DTLS has not completed.</summary>
        Task<RTCDtlsFingerprints?> GetVerifiedFingerprintsAsync();

        /// <summary>
        /// Closes the channel AND its connection, once the peer has what was just sent (such as a Reject). Called when a handshake or
        /// pairing fails: an unauthenticated peer keeps no connection. Nothing more is received from this call on. Returns at once.
        /// </summary>
        void Close();
    }

    /// <summary>An <see cref="ISwarmControlChannel"/> over an open RTC data channel.</summary>
    public sealed class RtcSwarmControlChannel : ISwarmControlChannel, IDisposable
    {
        /// <summary>The data channel label Swarm uses for control messages.</summary>
        public const string Label = "swarm-ctl";

        /// <summary>The most control messages queued before the peer is considered to be flooding and the channel is closed.</summary>
        public const int MaxQueuedMessages = 64;

        private readonly IRTCPeerConnection _pc;
        private readonly IRTCDataChannel _dc;
        // FullMode.Wait, NOT DropWrite: with DropWrite, TryWrite on a full queue silently drops the item and still returns
        // true, so an overrunning peer would never be detected (caught by Session_Overrun_ClosesOnlyThatPeer, 2026-11-29).
        private readonly Channel<WireFrame> _inbox = Channel.CreateBounded<WireFrame>(new BoundedChannelOptions(MaxQueuedMessages) { FullMode = BoundedChannelFullMode.Wait });
        private readonly object _gate = new();
        private Action<WireFrame>? _forward;
        private readonly TaskCompletionSource _peerClosed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _closing;
        private volatile bool _spokeLast; // the last message on the channel is ours: the peer may not have it yet

        /// <summary>
        /// How long the connection is kept for the peer to take the last message and close, once that message has left this device:
        /// SCTP sends a lost packet again after 1, 2 and 4 s.
        /// </summary>
        internal static readonly TimeSpan LastMessageWait = TimeSpan.FromSeconds(5);
        // However slowly a full send buffer empties, the connection does not outlive this.
        private static readonly TimeSpan CloseLimit = TimeSpan.FromSeconds(60);

        /// <summary>Completes when a <see cref="Close"/> of this side has closed the connection.</summary>
        internal Task Closed => _closed.Task;

        /// <summary>The peer connection this channel belongs to.</summary>
        public IRTCPeerConnection PeerConnection => _pc;

        /// <summary>The wrapped data channel.</summary>
        public IRTCDataChannel DataChannel => _dc;

        /// <summary>What the peer knew at the end of the handshake that ran on this channel; null when none did.</summary>
        internal Registry.PeerKnowledge? PeerKnows { get; set; }

        /// <summary>
        /// Wraps an open data channel on <paramref name="pc"/>. Wrap a channel as soon as it opens: messages are buffered
        /// from then on, so nothing the peer sends before this side is ready is lost.
        /// </summary>
        public RtcSwarmControlChannel(IRTCPeerConnection pc, IRTCDataChannel dc)
        {
            _pc = pc;
            _dc = dc;
            // In the browser the bytes stay in JavaScript until somebody needs them here.
            if (OperatingSystem.IsBrowser()) _dc.OnArrayBufferMessage += OnBuffer;
            else _dc.OnBinaryMessage += OnBytes;
            _dc.OnClose += OnClosed;
        }

        private void OnBytes(byte[] message) => OnMessage(new WireFrame(message));
        private void OnBuffer(ArrayBuffer message) => OnMessage(new WireFrame(message));

        private void OnMessage(WireFrame message)
        {
            lock (_gate)
            {
                _spokeLast = false;
                if (_forward != null) { _forward(message); return; }
                // A peer that overruns the bounded inbox is closed, not buffered without limit (PLAN-Swarm: flow control).
                if (!_inbox.Writer.TryWrite(message)) { message.Dispose(); Close(); }
            }
        }

        /// <summary>
        /// Hands the channel to a session: everything still queued is passed to <paramref name="forward"/> in order, then every
        /// later message goes straight to it. Done under one lock, so no message is lost or reordered at the switch. A peer
        /// may finish its handshake first and send at once, while this side is still verifying its proof; those messages
        /// wait here and are handed over.
        /// </summary>
        public void HandOff(Action<byte[]> forward) => HandOffFrames(frame => forward(frame.TakeBytes()));

        internal void HandOffFrames(Action<WireFrame> forward)
        {
            lock (_gate)
            {
                while (_inbox.Reader.TryRead(out var m)) forward(m);
                _forward = forward;
            }
        }

        private void OnClosed()
        {
            _peerClosed.TrySetResult();
            _inbox.Writer.TryComplete(new InvalidOperationException("The control channel closed."));
        }

        /// <summary>Sends one message. A channel that is no longer open throws <see cref="InvalidOperationException"/> on every platform.</summary>
        public void Send(byte[] message)
        {
            if (_dc.ReadyState != "open") throw new InvalidOperationException($"The data channel is {_dc.ReadyState}.");
            _spokeLast = true; // before the send: the answer may arrive at once
            // The browser throws InvalidStateError (a JSException) if the channel closes between the check and the send.
            try { _dc.Send(message); }
            catch (Exception ex) when (ex is not InvalidOperationException) { throw new InvalidOperationException($"Send failed: {ex.Message}", ex); }
        }

        /// <inheritdoc/>
        public async ValueTask<byte[]> ReceiveAsync(CancellationToken cancellationToken) => (await _inbox.Reader.ReadAsync(cancellationToken)).TakeBytes();

        /// <inheritdoc/>
        public Task<RTCDtlsFingerprints?> GetVerifiedFingerprintsAsync() => _pc.GetDtlsFingerprintsAsync();

        /// <inheritdoc/>
        public void Close()
        {
            if (Interlocked.Exchange(ref _closing, 1) != 0) return;
            _inbox.Writer.TryComplete(new InvalidOperationException("The control channel was closed."));
            while (_inbox.Reader.TryRead(out var left)) left.Dispose(); // nobody reads these any more
            // Close the whole CONNECTION, not just this channel (PLAN-Swarm: anything before authentication that is not a
            // handshake frame "closes the connection"). A data-channel close is local only on desktop (no SCTP stream reset), so
            // closing only swarm-ctl left the peer's connection, and swarm-bulk, open until its own timeout.
            _ = CloseConnectionAfterDrainAsync();
        }

        // Closing a connection discards whatever the peer does not have yet, in the browser and on desktop (SCTP ABORT). An empty send
        // buffer is not enough to go by: a message handed to the network can be lost or still under way, and the ABORT right behind
        // it then arrives first (Worf, 2026-12-24: on a busy device a new hive member never got the message that let it in). Only the
        // peer knows that it has read our last word, and it closes when it has. So when the last word was ours, the peer closes first.
        private async Task CloseConnectionAfterDrainAsync()
        {
            try { if (_spokeLast) await WaitForPeerAsync(_peerClosed.Task); } catch { }
            try { _dc.Close(); } catch { }
            try { _pc.Close(); } catch { }
            _closed.TrySetResult();
        }

        /// <summary>
        /// Waits until the peer closes the connection or <paramref name="answered"/> completes: true. False when neither happens within
        /// <see cref="LastMessageWait"/> after the last byte left the send buffer.
        /// </summary>
        internal async Task<bool> WaitForPeerAsync(Task answered)
        {
            var start = Environment.TickCount64;
            var progress = start;
            var buffered = long.MaxValue;
            while (_dc.ReadyState == "open")
            {
                if (await Task.WhenAny(_peerClosed.Task, answered, Task.Delay(50)) is var done && (done == _peerClosed.Task || done == answered)) return true;
                var now = Environment.TickCount64;
                var left = _dc.BufferedAmount;
                if (left < buffered && left > 0) progress = now; // still leaving
                else if (left == 0 && buffered > 0) progress = now; // the last of it has just left
                buffered = left;
                if (now - progress > LastMessageWait.TotalMilliseconds || now - start > CloseLimit.TotalMilliseconds) return false;
            }
            return true;
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            if (OperatingSystem.IsBrowser()) _dc.OnArrayBufferMessage -= OnBuffer;
            else _dc.OnBinaryMessage -= OnBytes;
            _dc.OnClose -= OnClosed;
        }
    }
}
