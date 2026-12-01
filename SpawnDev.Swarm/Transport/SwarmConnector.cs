using System.Security.Cryptography;
using SpawnDev.RTC;
using SpawnDev.RTC.Signaling;
using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.SpawnJS.Cryptography;

namespace SpawnDev.Swarm.Transport
{
    /// <summary>
    /// Joins this device to its swarm over a WebTorrent-protocol tracker and turns every peer it meets into an authenticated
    /// <see cref="SwarmSession"/>: tracker signaling, the two data channels (wrapped the moment they appear, so nothing a peer
    /// sends early is lost), the handshake on swarm-ctl, then <see cref="OnSession"/>.
    /// <para>The tracker is untrusted (PLAN-Swarm.md): it sees IP addresses and a room hash derived from the hive id, never the
    /// hive id itself. A peer it introduces must still pass the handshake; one that fails is closed and reported through
    /// <see cref="OnHandshakeFailed"/>.</para>
    /// </summary>
    public sealed class SwarmConnector : IAsyncDisposable
    {
        private readonly IPortableCrypto _crypto;
        private readonly SwarmKey _deviceKey;
        private readonly RegistryVerifier _verifier;
        private readonly string _trackerUrl;
        private readonly RTCPeerConnectionConfig? _config;
        private readonly object _lock = new();
        private readonly Dictionary<IRTCPeerConnection, PeerState> _outbound = new();
        private readonly Dictionary<string, PeerState> _byRemote = new();
        private TrackerSignalingClient? _client;
        private RtcPeerConnectionRoomHandler? _handler;
        private RoomKey _room;

        private sealed class PeerState
        {
            public required IRTCPeerConnection Pc { get; init; }
            public RtcSwarmControlChannel? Control;
            public RtcSwarmControlChannel? Bulk;
            public bool HandshakeStarted;
        }

        /// <summary>
        /// Called with each authenticated, NOT yet started session. Register handlers on it, then call
        /// <see cref="SwarmSession.Start"/>.
        /// </summary>
        public Func<SwarmSession, Task>? OnSession { get; set; }

        /// <summary>Raised when a peer the tracker introduced fails the handshake. Its connection has been closed.</summary>
        public event Action<SwarmHandshakeResult>? OnHandshakeFailed;

        /// <summary>The handshake timeout for each peer.</summary>
        public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(15);

        /// <summary>
        /// Sets the tracker WebSocket's options before every connect (desktop): for example, pin a self-hosted tracker's
        /// self-signed certificate. Null in the browser, where the page's TLS applies.
        /// </summary>
        public Action<System.Net.WebSockets.ClientWebSocketOptions>? ConfigureSocket { get; init; }

        /// <summary>How many offers each announce carries.</summary>
        public int NumWant { get; init; } = 5;

        /// <summary>
        /// Use TURN credentials from the tracker (a SpawnDev.RTC 2.5.5+ tracker that issues them, such as the SpawnDev hub). The
        /// connector announces without offers, asks the tracker on its own socket (only that socket can get credentials for this
        /// peer), keeps them fresh, and ADDS them to the ICE servers of every new connection (the config's own entries stay; its
        /// IceTransportPolicy, e.g. "relay" for a relay-only diagnostic, is kept). A tracker that offers none raises
        /// <see cref="TurnWarning"/> and connections go ahead without TURN.
        /// </summary>
        public bool UseTrackerTurn { get; init; }

        /// <summary>Raised when <see cref="UseTrackerTurn"/> is set but the tracker gave no TURN credentials (not offered, refused, or no answer).</summary>
        public event Action<string>? TurnWarning;

        /// <summary>The tracker's current TURN credentials, or null.</summary>
        public TrackerTurnCredentials? TurnCredentials => _client?.TurnCredentials;

        /// <summary>Each session's <see cref="SwarmSession.HeartbeatInterval"/> (default 1 s).</summary>
        public TimeSpan HeartbeatInterval
        {
            get => _heartbeatInterval;
            init => _heartbeatInterval = value > TimeSpan.Zero ? value : throw new ArgumentOutOfRangeException(nameof(HeartbeatInterval), "must be positive");
        }
        private readonly TimeSpan _heartbeatInterval = TimeSpan.FromSeconds(1);

        /// <summary>
        /// Each session's <see cref="SwarmSession.MissedBeatsBeforeClose"/> (default 6, at least 2). A hive with only desktop peers can
        /// set 3 for faster crash detection; keep 6 where browser peers may sit in a background tab (see the session's remarks).
        /// The connector creates the sessions, so this is the only place a connector user can set it.
        /// </summary>
        public int MissedBeatsBeforeClose
        {
            get => _missedBeats;
            init => _missedBeats = value >= 2 ? value : throw new ArgumentOutOfRangeException(nameof(MissedBeatsBeforeClose), "must be at least 2");
        }
        private readonly int _missedBeats = 6;

        /// <summary>Creates a connector for this device.</summary>
        public SwarmConnector(IPortableCrypto crypto, SwarmKey deviceKey, RegistryVerifier verifier, string trackerUrl, RTCPeerConnectionConfig? config = null)
        {
            _crypto = crypto;
            _deviceKey = deviceKey;
            _verifier = verifier;
            _trackerUrl = trackerUrl;
            _config = config;
        }

        /// <summary>
        /// The tracker room for a hive: the first 20 bytes of SHA-256 over the canonical room tag and the hive id. The
        /// tracker learns this hash, not the hive id.
        /// </summary>
        public static async Task<RoomKey> RoomForHiveAsync(IPortableCrypto crypto, byte[] hiveId)
        {
            var hash = await crypto.Digest("SHA-256", new CanonicalWriter().Tag("SpawnDev.Swarm/v1/room").Bytes(hiveId).ToArray());
            return RoomKey.FromBytes(hash.AsSpan(0, RoomKey.Length));
        }

        /// <summary>Connects to the tracker, joins the hive's room and announces.</summary>
        public async Task StartAsync(CancellationToken cancellationToken = default)
        {
            if (_client != null) throw new InvalidOperationException("Already started.");
            _room = await RoomForHiveAsync(_crypto, _verifier.HiveId);
            _handler = new RtcPeerConnectionRoomHandler(_config) { DataChannelLabel = RtcSwarmControlChannel.Label };
            _handler.OnPeerConnectionCreated = OnPeerConnectionCreated;
            _handler.OnPeerConnection += OnPeerConnection;
            _handler.OnDataChannel += OnDataChannel;
            if (UseTrackerTurn) _handler.ConfigProvider = () => TrackerTurn.Merge(_config, _client?.TurnCredentials);
            _client = new TrackerSignalingClient(_trackerUrl, RandomNumberGenerator.GetBytes(20), ConfigureSocket);
            _client.Subscribe(_room, _handler);
            if (UseTrackerTurn)
            {
                await TrackerTurn.PrepareAsync(_client, _room, w => TurnWarning?.Invoke(w), cancellationToken);
                await _client.AnnounceAsync(_room, new AnnounceOptions { NumWant = NumWant }, cancellationToken);
            }
            else await _client.AnnounceAsync(_room, new AnnounceOptions { Event = "started", NumWant = NumWant }, cancellationToken);
        }

        private Task OnPeerConnectionCreated(IRTCPeerConnection pc, string remoteHex)
        {
            lock (_lock)
            {
                if (remoteHex.Length == 0)
                {
                    // An offer this side makes: the handler created swarm-ctl; add swarm-bulk and wrap it now.
                    var bulk = pc.CreateDataChannel(SwarmSession.BulkLabel);
                    _outbound[pc] = new PeerState { Pc = pc, Bulk = new RtcSwarmControlChannel(pc, bulk) };
                }
                else
                {
                    // An offer from the peer: its channels arrive through OnDataChannel.
                    _byRemote[remoteHex] = new PeerState { Pc = pc };
                }
            }
            return Task.CompletedTask;
        }

        private void OnPeerConnection(IRTCPeerConnection pc, string remoteHex)
        {
            lock (_lock)
            {
                if (_outbound.Remove(pc, out var state)) _byRemote[remoteHex] = state;
            }
        }

        private void OnDataChannel(IRTCDataChannel dc, string remoteHex)
        {
            PeerState? ready = null;
            lock (_lock)
            {
                if (!_byRemote.TryGetValue(remoteHex, out var state)) return;
                var wrapped = new RtcSwarmControlChannel(state.Pc, dc);
                if (dc.Label == RtcSwarmControlChannel.Label) state.Control ??= wrapped;
                else if (dc.Label == SwarmSession.BulkLabel) state.Bulk ??= wrapped;
                else { try { dc.Close(); } catch { } return; }
                if (state.Control != null && state.Bulk != null && !state.HandshakeStarted) { state.HandshakeStarted = true; ready = state; }
            }
            if (ready != null) _ = RunPeerAsync(ready);
        }

        private async Task RunPeerAsync(PeerState state)
        {
            var ctl = state.Control!;
            if (ctl.DataChannel.ReadyState != "open")
            {
                var open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                ctl.DataChannel.OnOpen += () => open.TrySetResult();
                if (ctl.DataChannel.ReadyState == "open") open.TrySetResult();
                if (await Task.WhenAny(open.Task, Task.Delay(HandshakeTimeout)) != open.Task)
                {
                    Fail(state, new SwarmHandshakeResult(HandshakeFailure.Timeout, "swarm-ctl never opened", null, null));
                    return;
                }
            }
            var result = await new SwarmHandshake(_crypto, _deviceKey, _verifier) { Timeout = HandshakeTimeout }.RunAsync(ctl);
            if (!result.Succeeded) { Fail(state, result); return; }
            var session = new SwarmSession(result.PeerDevicePublicKey!, _verifier, ctl, state.Bulk!)
            {
                HeartbeatInterval = HeartbeatInterval,
                MissedBeatsBeforeClose = MissedBeatsBeforeClose,
            };
            // When the session ends (PeerUnresponsive, revoked, closed), end its connection too. SpawnDev.RTC's room handler
            // keeps a CONNECTED connection against duplicate offers from the same peer (RTC 2.5.1), so a dead session's
            // still-connected peer connection would otherwise block that peer from reconnecting until ICE gives up (~17.5 s).
            _ = session.Closed.ContinueWith(_ => { try { state.Pc.Close(); } catch { } }, TaskScheduler.Default);
            if (OnSession != null) await OnSession(session);
        }

        private void Fail(PeerState state, SwarmHandshakeResult result)
        {
            try { state.Pc.Close(); } catch { }
            OnHandshakeFailed?.Invoke(result);
        }

        /// <inheritdoc/>
        public async ValueTask DisposeAsync()
        {
            if (_client != null)
            {
                try { await _client.AnnounceAsync(_room, new AnnounceOptions { Event = "stopped" }); } catch { }
                await _client.DisposeAsync();
            }
            _handler?.Dispose();
        }
    }
}
