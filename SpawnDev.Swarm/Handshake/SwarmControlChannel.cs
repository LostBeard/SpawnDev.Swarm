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

        /// <summary>Closes the channel.</summary>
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
        private readonly Channel<byte[]> _inbox = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(MaxQueuedMessages) { FullMode = BoundedChannelFullMode.DropWrite });

        /// <summary>Wraps an open data channel on <paramref name="pc"/>.</summary>
        public RtcSwarmControlChannel(IRTCPeerConnection pc, IRTCDataChannel dc)
        {
            _pc = pc;
            _dc = dc;
            _dc.OnBinaryMessage += OnMessage;
            _dc.OnClose += OnClosed;
        }

        private void OnMessage(byte[] message)
        {
            // A peer that overruns the bounded inbox is closed, not buffered without limit (PLAN-Swarm: flow control).
            if (!_inbox.Writer.TryWrite(message)) Close();
        }

        private void OnClosed() => _inbox.Writer.TryComplete(new InvalidOperationException("The control channel closed."));

        /// <inheritdoc/>
        public void Send(byte[] message) => _dc.Send(message);

        /// <inheritdoc/>
        public ValueTask<byte[]> ReceiveAsync(CancellationToken cancellationToken) => _inbox.Reader.ReadAsync(cancellationToken);

        /// <inheritdoc/>
        public Task<RTCDtlsFingerprints?> GetVerifiedFingerprintsAsync() => _pc.GetDtlsFingerprintsAsync();

        /// <inheritdoc/>
        public void Close()
        {
            _inbox.Writer.TryComplete(new InvalidOperationException("The control channel was closed."));
            try { _dc.Close(); } catch { }
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            _dc.OnBinaryMessage -= OnMessage;
            _dc.OnClose -= OnClosed;
        }
    }
}
