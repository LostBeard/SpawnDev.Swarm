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
        // By connection, not by peer: while two offers cross, a peer has two, and the one that is given up must not get the other's channels.
        private readonly Dictionary<IRTCPeerConnection, PeerState> _peers = new();
        private TrackerSignalingClient? _client;
        // Test hook: its end is what the tracker sees of a page that was closed.
        internal TrackerSignalingClient? Client => _client;
        private RtcPeerConnectionRoomHandler? _handler;
        private readonly SwarmRegistrySync _sync;
        private readonly HashSet<SwarmSession> _sessions = new();
        private readonly HashSet<SwarmSession> _unfinished = new(); // also those that are closed and still saying goodbye
        private RoomKey _room;

        private sealed class PeerState
        {
            public required IRTCPeerConnection Pc { get; init; }
            public RtcSwarmControlChannel? Control;
            public RtcSwarmControlChannel? Bulk;
            public bool HandshakeStarted;
            public string PeerId = ""; // of the tracker
            public SwarmSession? Session;
            public bool Answered, HasSession; // answered and no session yet: a connection in the making
        }

        /// <summary>
        /// Called with each authenticated, NOT yet started session. Register handlers on it, then call
        /// <see cref="SwarmSession.Start"/>.
        /// </summary>
        public Func<SwarmSession, Task>? OnSession { get; set; }

        /// <summary>
        /// Registry sync over this connector's sessions: every session whose peer speaks handshake 4+ gets registry pushes, so a
        /// change an owner makes (a device added, a co-owner, a revocation, a takeover) reaches connected members within seconds.
        /// </summary>
        public SwarmRegistrySync RegistrySync => _sync;

        /// <summary>
        /// Raised once when an adopted registry no longer lists THIS device: the connector has closed every session; tell the person
        /// "this device was removed from the hive".
        /// </summary>
        public event Action? RemovedFromHive;

        // Test hook: the handshake version this connector announces (to play a 0.3.0 member).
        internal ushort? HandshakeAnnouncedVersion { get; init; }

        // Test hook: see SwarmHandshake.BeforeProof.
        internal Func<Task>? BeforeProof { get; init; }

        /// <summary>
        /// Raised when a peer the tracker introduced fails the handshake, or no connection to it opens within <see cref="HandshakeTimeout"/>
        /// (<see cref="HandshakeFailure.Timeout"/>, on both sides). Its connection closes as soon as it has the reason (seconds at most).
        /// </summary>
        public event Action<SwarmHandshakeResult>? OnHandshakeFailed;

        /// <summary>The handshake timeout for each peer.</summary>
        public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(15);

        /// <summary>
        /// Sets the tracker WebSocket's options before every connect (desktop): for example, pin a self-hosted tracker's
        /// self-signed certificate. Null in the browser, where the page's TLS applies.
        /// </summary>
        public Action<System.Net.WebSockets.ClientWebSocketOptions>? ConfigureSocket { get; init; }

        /// <summary>How many offers an announce carries at most. It carries fewer when fewer devices are in the room, and none when all of them are connected.</summary>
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
            _sync = new SwarmRegistrySync(verifier, deviceKey.PublicKey);
            _sync.RemovedFromHive += OnRemovedFromHive;
            _verifier.Accepted += OnRegistryAdopted;
        }

        // Every adoption re-checks every session: a peer the new registry revokes OR no longer lists is closed now, not at its
        // next message or reconnect (Data).
        // The close waits a moment so the push just sent can reach the peer it removes (it then knows it was removed); meanwhile
        // every message it sends is already checked against the new registry, so the grace grants it nothing.
        private void OnRegistryAdopted(SwarmRegistry registry)
        {
            SwarmSession[] sessions;
            lock (_lock) sessions = _sessions.ToArray();
            _ = Task.Delay(RevocationGrace).ContinueWith(_ => { foreach (var s in sessions) { try { s.OnRegistryChanged(); } catch { } } }, TaskScheduler.Default);
        }

        /// <summary>How long after adopting a registry the sessions of peers it revokes or no longer lists are closed (default 1 s).</summary>
        public TimeSpan RevocationGrace { get; init; } = TimeSpan.FromSeconds(1);

        // This device is no longer in the hive. The sync has just pushed the registry that removed it to every open session; the
        // close waits the same grace as a revocation so that push can leave (an owner leaving its hive: Lore). Then every session
        // closes and RemovedFromHive is raised (the sessions are closed when the event fires).
        private void OnRemovedFromHive()
        {
            _ = Task.Delay(RevocationGrace).ContinueWith(_ =>
            {
                SwarmSession[] sessions;
                lock (_lock) sessions = _sessions.ToArray();
                foreach (var s in sessions) { try { s.Close(); } catch { } }
                try { RemovedFromHive?.Invoke(); } catch { }
            }, TaskScheduler.Default);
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
            Prepare();
            if (UseTrackerTurn) _handler.ConfigProvider = () => TrackerTurn.Merge(_config, _client?.TurnCredentials);
            _client = new TrackerSignalingClient(_trackerUrl, RandomNumberGenerator.GetBytes(20), ConfigureSocket);
            _client.Subscribe(_room, _handler);
            _client.OnConnected += OnTrackerConnected;
            _client.OnSwarmStats += OnSwarmStats;
            if (UseTrackerTurn)
            {
                await TrackerTurn.PrepareAsync(_client, _room, w => TurnWarning?.Invoke(w), cancellationToken);
                await _client.AnnounceAsync(_room, new AnnounceOptions { NumWant = Offers(), NumWantNow = Offers }, cancellationToken); // the tracker has said by now who is there
            }
            else await _client.AnnounceAsync(_room, new AnnounceOptions { Event = "started", NumWant = NumWant, NumWantNow = Offers }, cancellationToken);
        }

        // Test hook: the connector without a tracker; the test carries offers and answers.
        [System.Diagnostics.CodeAnalysis.MemberNotNull(nameof(_handler))]
        internal RtcPeerConnectionRoomHandler Prepare()
        {
            _handler = new RtcPeerConnectionRoomHandler(_config) { DataChannelLabel = RtcSwarmControlChannel.Label, AsksAgainSoon = false }; // this class looks for missing devices itself: it knows its members
            _handler.OnPeerConnectionCreated = OnPeerConnectionCreated;
            _handler.OnPeerConnection += OnPeerConnection;
            _handler.OnPeerDataChannel += OnDataChannel;
            _handler.OnPeerConnectionDropped += Forget;
            _handler.OnPeerGone += OnPeerGone;
            return _handler;
        }

        // Test hook: the connections this connector keeps a state for.
        internal int Tracked { get { lock (_lock) return _peers.Count; } }

        private Task OnPeerConnectionCreated(IRTCPeerConnection pc, string remoteHex)
        {
            Interlocked.Increment(ref ConnectionsMade);
            var state = new PeerState { Pc = pc };
            // An offer this side makes: the handler created swarm-ctl; add swarm-bulk and wrap it now. The channels of an offer from the peer arrive later.
            if (remoteHex.Length == 0) state.Bulk = new RtcSwarmControlChannel(pc, pc.CreateDataChannel(SwarmSession.BulkLabel));
            lock (_lock) _peers[pc] = state;
            return Task.CompletedTask;
        }

        // The channels of an offer from the peer come with the connection. Without this, an attempt that never connects ended on this side without a word.
        private void OnPeerConnection(IRTCPeerConnection pc, string remoteHex)
        {
            lock (_lock)
                if (_peers.TryGetValue(pc, out var state))
                {
                    state.Answered = true;
                    state.PeerId = remoteHex;
                    if (state.Bulk == null) _ = WaitForChannelsAsync(state);
                }
        }

        // The tracker says that this peer's connection to it has ended. Its session asks the peer itself.
        private void OnPeerGone(string remoteHex)
        {
            SwarmSession[] sessions;
            lock (_lock) sessions = _peers.Values.Where(p => p.PeerId == remoteHex && p.Session != null).Select(p => p.Session!).ToArray();
            foreach (var session in sessions) session.PeerMayBeGone();
        }

        private async Task WaitForChannelsAsync(PeerState state)
        {
            await Task.Delay(HandshakeTimeout);
            lock (_lock) if (state.HandshakeStarted) return;
            GiveUp(state, "the connection never opened");
        }

        private void GiveUp(PeerState state, string detail)
        {
            bool gaveWay;
            lock (_lock) gaveWay = !_peers.Remove(state.Pc); // for another connection to the same peer: no failure
            try { state.Pc.Close(); } catch { }
            if (!gaveWay) OnHandshakeFailed?.Invoke(new SwarmHandshakeResult(HandshakeFailure.Timeout, detail, null, null));
        }

        private void Forget(IRTCPeerConnection pc)
        {
            lock (_lock) _peers.Remove(pc);
        }

        private void OnDataChannel(IRTCPeerConnection pc, IRTCDataChannel dc, string remoteHex)
        {
            PeerState? ready = null;
            lock (_lock)
            {
                if (!_peers.TryGetValue(pc, out var state)) return;
                var wrapped = new RtcSwarmControlChannel(pc, dc);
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
                    GiveUp(state, "swarm-ctl never opened");
                    return;
                }
            }
            var handshake = HandshakeAnnouncedVersion is { } v
                ? new SwarmHandshake(_crypto, _deviceKey, _verifier) { Timeout = HandshakeTimeout, BeforeProof = BeforeProof, AnnouncedVersion = v }
                : new SwarmHandshake(_crypto, _deviceKey, _verifier) { Timeout = HandshakeTimeout, BeforeProof = BeforeProof };
            var result = await handshake.RunAsync(ctl);
            if (!result.Succeeded) { Forget(state.Pc); OnHandshakeFailed?.Invoke(result); return; } // the handshake closes the connection, once the peer has its Reject
            var session = new SwarmSession(result.PeerDevicePublicKey!, _verifier, ctl, state.Bulk!)
            {
                HeartbeatInterval = HeartbeatInterval,
                MissedBeatsBeforeClose = MissedBeatsBeforeClose,
                PeerVersion = result.PeerVersion,
            };
            // A peer older than handshake 4 is never sent a push. A connector playing an older member (the test hook) does not take
            // pushes either, exactly as a 0.3.0 build has no handler for them.
            if ((HandshakeAnnouncedVersion ?? Handshake.SwarmHello.CurrentVersion) >= SwarmRegistrySync.MinimumPeerVersion) _sync.Attach(session);
            lock (_lock) { state.HasSession = true; state.Session = session; _sessions.Add(session); _unfinished.Add(session); _lost.Remove(Convert.ToHexString(session.PeerDevicePublicKey)); _closed.Remove(Convert.ToHexString(session.PeerDevicePublicKey)); }
            _ = session.Closed.ContinueWith(t =>
            {
                var lost = t.Result is SwarmCloseReason.ChannelClosed or SwarmCloseReason.ConnectionLost or SwarmCloseReason.PeerUnresponsive;
                lock (_lock) { _sessions.Remove(session); if (lost) _closed.Remove(Convert.ToHexString(session.PeerDevicePublicKey)); else _closed.Add(Convert.ToHexString(session.PeerDevicePublicKey)); }
                if (lost) FindAgain(session.PeerDevicePublicKey);
            }, TaskScheduler.Default);
            // When the session ends (PeerUnresponsive, revoked, closed), end its connection too. SpawnDev.RTC's room handler
            // keeps a CONNECTED connection against duplicate offers from the same peer (RTC 2.5.1), so a dead session's
            // still-connected peer connection would otherwise block that peer from reconnecting until ICE gives up (~17.5 s).
            // Not before the peer has the goodbye: closing the connection would drop it, and the peer would see a lost connection.
            _ = session.Finished.ContinueWith(_ => { try { state.Pc.Close(); } catch { } lock (_lock) { _unfinished.Remove(session); _peers.Remove(state.Pc); } }, TaskScheduler.Default);
            // The handshake judged the peer by the registry of that moment. When one adopted since then removes the peer or this device,
            // OnRegistryAdopted did not know this session yet: end it the same way, and the app never gets it.
            var now = _verifier.Current;
            var peerIsIn = now != null && now.HasRole(session.PeerDevicePublicKey, SwarmRole.Worker);
            if (!peerIsIn || !now!.HasRole(_deviceKey.PublicKey, SwarmRole.Worker))
            {
                await Task.Delay(RevocationGrace); // the push that says so has to leave first
                if (peerIsIn) { session.Close(); return; }
                session.OnRegistryChanged();
                OnHandshakeFailed?.Invoke(new SwarmHandshakeResult(now != null && now.IsRevoked(session.PeerDevicePublicKey) ? HandshakeFailure.PeerRevoked : HandshakeFailure.PeerNotEnrolled,
                    "the peer was removed from the hive during the handshake", session.PeerDevicePublicKey, null));
                return;
            }
            if (OnSession != null) await OnSession(session);
        }

        // When to announce after a connection was lost: when both sides saw it; when the peer noticed it by its own silence limit (6 s); and
        // when ICE has given up on a network that went away.
        internal TimeSpan[] FindAgainAfter { get; init; } = { TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(8), TimeSpan.FromSeconds(25) };
        // One announce serves every peer that was lost, and makes NumWant new connections.
        internal TimeSpan FindAgainPause { get; init; } = TimeSpan.FromSeconds(5);
        private long _announcedAt = long.MinValue / 2; // Environment.TickCount64
        private readonly CancellationTokenSource _ended = new();
        // The peers that were lost and are not back, with the number of the search that is theirs: a newer one ends the one before.
        private readonly Dictionary<string, (byte[] Peer, int Search)> _lost = new();
        private int _searches;

        private void FindAgain(byte[] peer, bool trackerIsBack = false)
        {
            int search;
            lock (_lock) _lost[Convert.ToHexString(peer)] = (peer, search = ++_searches);
            _ = FindAgainAsync(peer, search, trackerIsBack);
        }

        // A tracker that was away for longer than a search lasts (a hub that restarts) took every attempt with it. The client announces once when it
        // is back, and if that connection fails, the next chance would be the regular announce (2026-12-28: a phone waited 164 and 280 s).
        private void OnTrackerConnected()
        {
            byte[][] lost;
            lock (_lock) { _others = -1; _offeredFor = int.MaxValue; _closed.Clear(); lost = _lost.Values.Select(l => l.Peer).ToArray(); }
            foreach (var peer in lost) FindAgain(peer, trackerIsBack: true);
        }

        // A peer that was lost without a goodbye may well be alive: a busy page, a network that changed. Both would wait for the tracker's next
        // regular announce, up to 120 s on the hub.
        private async Task FindAgainAsync(byte[] peer, int search, bool trackerIsBack)
        {
            var client = _client;
            if (client == null) return;
            var lostAt = Environment.TickCount64;
            try
            {
                foreach (var after in trackerIsBack ? FindAgainAfter.Skip(1) : FindAgainAfter) // the client itself announces first when it is back
                {
                    // Not at the same moment as the peer, or the offers cross.
                    var due = lostAt + (long)after.TotalMilliseconds + Random.Shared.Next(500);
                    while (true)
                    {
                        long wait;
                        lock (_lock)
                        {
                            var now = Environment.TickCount64;
                            var key = Convert.ToHexString(peer);
                            if (!_lost.TryGetValue(key, out var mine) || mine.Search != search) return;
                            if (_sessions.Any(s => s.PeerDevicePublicKey.AsSpan().SequenceEqual(peer))
                                || _verifier.Current is not { } reg || !reg.HasRole(peer, SwarmRole.Worker) || !reg.HasRole(_deviceKey.PublicKey, SwarmRole.Worker))
                            {
                                _lost.Remove(key);
                                return;
                            }
                            if (_announcedAt >= due) break; // for another peer
                            wait = Math.Max(due, _announcedAt + (long)FindAgainPause.TotalMilliseconds) - now;
                            if (wait <= 0) _announcedAt = now;
                        }
                        if (wait > 0) { await Task.Delay(TimeSpan.FromMilliseconds(wait), _ended.Token); continue; }
                        await client.AnnounceAsync(_room, new AnnounceOptions { NumWant = NumWant, NumWantNow = Offers }, _ended.Token);
                        break;
                    }
                }
            }
            catch { } // the connector has ended, or the tracker is away: its client announces when it is back
        }

        // When to look for devices that are in the room and not connected, counted from the tracker's word that they are there. Longer than a connection
        // over a relay takes, and a few times only: a device in the room may be one that is no member any more.
        internal TimeSpan[] LookAgainAfter { get; init; } = { TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(12), TimeSpan.FromSeconds(30) };
        internal int ConnectionsMade; // tests
        private int _others = -1, _looks; // -1: this tracker has not said yet how many are there
        private int _offeredFor = int.MaxValue; // how many others the last offers were made for
        private bool _looking;
        private readonly HashSet<string> _closed = new(); // devices whose session was closed on purpose, and that may still be in the room

        // The tracker says with each announce how many are in the room. A first connection that failed, or an offer that got lost on its way, left no trace
        // here, and the two met with the next regular announce only: up to 120 s later on the hub (2026-12-29: one of 60 starts of five devices at once).
        internal void OnSwarmStats(RoomKey room, SignalingSwarmStats stats)
        {
            var others = stats.Complete + stats.Incomplete - 1;
            TimeSpan after;
            bool offerNow;
            lock (_lock)
            {
                if (others < _others) _closed.Clear(); // one of them may have left, and somebody else counts now
                if (others != _others) { _others = others; _looks = 0; }
                // Devices that start together: whoever comes first hears of nobody, makes no offers, and is told a moment later that there are others. They may
                // have counted too few as well, and then nobody offers to that one (2027-01-01: a Mac and a phone, 7 s instead of 2 in nearly every round).
                offerNow = others > _offeredFor && SomebodyIsMissing();
                if (offerNow) { _offeredFor = others; _announcedAt = Environment.TickCount64; }
                if (_looking || _looks >= LookAgainAfter.Length || !SomebodyIsMissing()) after = default;
                else { _looking = true; after = LookAgainAfter[_looks++]; }
            }
            if (offerNow) _ = OfferAsync();
            if (after != default) _ = LookAgainAsync(after);
        }

        private async Task OfferAsync()
        {
            try { if (_client is { } client) await client.AnnounceAsync(_room, new AnnounceOptions { NumWant = Offers(), NumWantNow = Offers }, _ended.Token); }
            catch { } // the connector has ended, or the tracker is away
        }

        // Under _lock. A session that was closed on purpose is not looked for: it may come back with a regular announce, which nobody hurries.
        private bool SomebodyIsMissing() => _others > Connected().Union(_closed).Count();
        private IEnumerable<string> Connected() => _sessions.Select(s => Convert.ToHexString(s.PeerDevicePublicKey)).Distinct();

        // Every offer is a connection that is made and thrown away if nobody takes it. On a small PC, five at each announce took seconds in which everything
        // else had to wait (2026-12-29). Whoever comes new makes offers too, so a device that has everybody needs none.
        internal int Offers()
        {
            lock (_lock)
            {
                _offeredFor = _others < 0 ? NumWant : _others;
                if (_others < 0 || _lost.Count > 0) return NumWant;
                return _others > Connected().Count() ? Math.Min(NumWant, _others) : 0; // as many as there are others: the tracker deals them out, also to those who are connected
            }
        }

        private async Task LookAgainAsync(TimeSpan after)
        {
            try
            {
                var wait = after + TimeSpan.FromMilliseconds(Random.Shared.Next(500)); // not at the same moment as the other one
                while (true)
                {
                    await Task.Delay(wait, _ended.Token);
                    lock (_lock)
                    {
                        if (!SomebodyIsMissing()) { _looking = false; return; }
                        // New offers could take the place of a connection in the making. It ends by itself after HandshakeTimeout at the latest.
                        var now = Environment.TickCount64;
                        var pause = _announcedAt + (long)FindAgainPause.TotalMilliseconds - now;
                        if (_peers.Values.Any(p => p.Answered && !p.HasSession)) wait = TimeSpan.FromMilliseconds(500);
                        else if (pause > 0) wait = TimeSpan.FromMilliseconds(pause);
                        else { _announcedAt = now; _looking = false; break; }
                    }
                }
                await OfferAsync(); // its answer brings the next look
            }
            catch { } // the connector has ended
        }

        private int _disposed;

        /// <summary>
        /// How long <see cref="DisposeAsync"/> waits at most, after closing its sessions, for the peers to have their goodbyes before all
        /// connections are closed. It goes on as soon as every peer has it, usually within one round trip. Default 2 s, in which a lost
        /// packet is sent again once.
        /// </summary>
        public TimeSpan GoodbyeFlush { get; init; } = TimeSpan.FromSeconds(2);

        /// <inheritdoc/>
        /// <remarks>Safe to call more than once (an app may dispose from its RemovedFromHive handler and again on shutdown).</remarks>
        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            _ended.Cancel();
            // Close the sessions FIRST, so each peer gets a goodbye (RemoteClosed) instead of seeing the connections drop; then
            // give the goodbyes GoodbyeFlush to arrive before the room handler closes the connections.
            SwarmSession[] open;
            lock (_lock) open = _sessions.Where(s => !s.Closed.IsCompleted).ToArray();
            foreach (var s in open) { try { s.Close(); } catch { } }
            Task[] goodbyes;
            lock (_lock) goodbyes = _unfinished.Select(s => s.Finished).ToArray();
            if (goodbyes.Length > 0) await Task.WhenAny(Task.WhenAll(goodbyes), Task.Delay(GoodbyeFlush));
            if (_client != null)
            {
                try { await _client.AnnounceAsync(_room, new AnnounceOptions { Event = "stopped" }); } catch { }
                await _client.DisposeAsync();
            }
            lock (_lock) _peers.Clear(); // attempts still waiting end without a report
            _handler?.Dispose();
            _verifier.Accepted -= OnRegistryAdopted;
            _sync.Dispose();
        }
    }
}
