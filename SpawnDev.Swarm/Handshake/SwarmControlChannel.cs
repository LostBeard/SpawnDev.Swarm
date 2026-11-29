using System.Threading.Channels;
using SpawnDev.RTC;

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
        /// Closes the channel AND its connection, after what was just sent (such as a Reject) has left. Called when a handshake or
        /// pairing fails: an unauthenticated peer keeps no connection.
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
        private readonly Channel<byte[]> _inbox = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(MaxQueuedMessages) { FullMode = BoundedChannelFullMode.Wait });
        private readonly object _gate = new();
        private Action<byte[]>? _forward;

        /// <summary>The peer connection this channel belongs to.</summary>
        public IRTCPeerConnection PeerConnection => _pc;

        /// <summary>The wrapped data channel.</summary>
        public IRTCDataChannel DataChannel => _dc;

        /// <summary>
        /// Wraps an open data channel on <paramref name="pc"/>. Wrap a channel as soon as it opens: messages are buffered
        /// from then on, so nothing the peer sends before this side is ready is lost.
        /// </summary>
        public RtcSwarmControlChannel(IRTCPeerConnection pc, IRTCDataChannel dc)
        {
            _pc = pc;
            _dc = dc;
            _dc.OnBinaryMessage += OnMessage;
            _dc.OnClose += OnClosed;
        }

        private void OnMessage(byte[] message)
        {
            lock (_gate)
            {
                if (_forward != null) { _forward(message); return; }
                // A peer that overruns the bounded inbox is closed, not buffered without limit (PLAN-Swarm: flow control).
                if (!_inbox.Writer.TryWrite(message)) Close();
            }
        }

        /// <summary>
        /// Hands the channel to a session: everything still queued is passed to <paramref name="forward"/> in order, then every
        /// later message goes straight to it. Done under one lock, so no message is lost or reordered at the switch. A peer
        /// may finish its handshake first and send at once, while this side is still verifying its proof; those messages
        /// wait here and are handed over.
        /// </summary>
        public void HandOff(Action<byte[]> forward)
        {
            lock (_gate)
            {
                while (_inbox.Reader.TryRead(out var m)) forward(m);
                _forward = forward;
            }
        }

        private void OnClosed() => _inbox.Writer.TryComplete(new InvalidOperationException("The control channel closed."));

        /// <summary>Sends one message. A channel that is no longer open throws <see cref="InvalidOperationException"/> on every platform.</summary>
        public void Send(byte[] message)
        {
            if (_dc.ReadyState != "open") throw new InvalidOperationException($"The data channel is {_dc.ReadyState}.");
            // The browser throws InvalidStateError (a JSException) if the channel closes between the check and the send.
            try { _dc.Send(message); }
            catch (Exception ex) when (ex is not InvalidOperationException) { throw new InvalidOperationException($"Send failed: {ex.Message}", ex); }
        }

        /// <inheritdoc/>
        public ValueTask<byte[]> ReceiveAsync(CancellationToken cancellationToken) => _inbox.Reader.ReadAsync(cancellationToken);

        /// <inheritdoc/>
        public Task<RTCDtlsFingerprints?> GetVerifiedFingerprintsAsync() => _pc.GetDtlsFingerprintsAsync();

        /// <inheritdoc/>
        public void Close()
        {
            _inbox.Writer.TryComplete(new InvalidOperationException("The control channel was closed."));
            // Close the whole CONNECTION, not just this channel (PLAN-Swarm: anything before authentication that is not a
            // handshake frame "closes the connection"). A data-channel close is local only on desktop (no SCTP stream reset), so
            // closing only swarm-ctl left the peer's connection, and swarm-bulk, open until its own timeout.
            _ = CloseConnectionAfterDrainAsync();
        }

        // SpawnDev.RTC's close sends SCTP ABORT first, which discards queued data: wait (bounded) for what was just sent, such as
        // a Reject naming the reason, to leave before closing.
        private async Task CloseConnectionAfterDrainAsync()
        {
            var deadline = Environment.TickCount64 + 1000;
            try
            {
                while (_dc.ReadyState == "open" && _dc.BufferedAmount > 0 && Environment.TickCount64 < deadline) await Task.Delay(10);
            }
            catch { }
            try { _dc.Close(); } catch { }
            try { _pc.Close(); } catch { }
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            _dc.OnBinaryMessage -= OnMessage;
            _dc.OnClose -= OnClosed;
        }
    }
}
