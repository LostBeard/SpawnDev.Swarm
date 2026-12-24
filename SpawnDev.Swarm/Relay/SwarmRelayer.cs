using System.Security.Cryptography;
using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.SpawnJS.Cryptography;

namespace SpawnDev.Swarm.Relay
{
    /// <summary>Why a received relay was not delivered. Each rule has its own value, so a test can prove which rule fired.</summary>
    public enum RelayDecision
    {
        /// <summary>Delivered (and forwarded while hops remain).</summary>
        Delivered,
        /// <summary>Already seen within the window (a duplicate path or a replay). Normal in a flood.</summary>
        Duplicate,
        /// <summary>The origin is over its relay rate; dropped before any signature work.</summary>
        RateLimited,
        /// <summary>IssuedAt is outside the allowed clock skew, or older than the seen window can still vouch for.</summary>
        OutsideSkew,
        /// <summary>The origin is not an active member of this member's verified registry (a registry sync is started).</summary>
        OriginUnknown,
        /// <summary>The origin is a member but below the inner type's minimum role.</summary>
        OriginRoleTooLow,
        /// <summary>No handler is registered for the inner type here.</summary>
        NoHandler,
        /// <summary>This member's own message came back.</summary>
        Own,
        /// <summary>Another hive's relay (closes the session).</summary>
        WrongHive,
        /// <summary>The origin's signature does not verify over the re-encoded bytes (closes the session).</summary>
        BadSignature,
        /// <summary>Not a valid encoding (closes the session).</summary>
        Malformed,
    }

    /// <summary>A relayed message delivered to a handler.</summary>
    public sealed record SwarmRelayed(byte[] Origin, byte[] MsgId, ushort InnerType, byte[] Payload, int Hops, uint AgeMs, SwarmSession? From);

    /// <summary>Settings for <see cref="SwarmRelayer"/>.</summary>
    public sealed record SwarmRelayOptions
    {
        /// <summary>Allowed clock skew S between an origin's IssuedAt and this member's clock.</summary>
        public TimeSpan MaxSkew { get; init; } = TimeSpan.FromMinutes(5);
        /// <summary>How long a seen (Origin, MsgId) is remembered, W. Must be at least <see cref="MaxSkew"/>.</summary>
        public TimeSpan SeenWindow { get; init; } = TimeSpan.FromMinutes(10);
        /// <summary>The most (Origin, MsgId) entries remembered; when full the oldest go, and anything issued before them is refused.</summary>
        public int MaxSeenEntries { get; init; } = 65536;
        /// <summary>A relay is forwarded while its Hops is below this.</summary>
        public int MaxHops { get; init; } = 4;
        /// <summary>Sustained relays per second accepted from one origin (token bucket rate).</summary>
        public double PerOriginRatePerSecond { get; init; } = 20;
        /// <summary>Burst allowance per origin (token bucket size).</summary>
        public double PerOriginBurst { get; init; } = 40;
        /// <summary>The least time between two registry offers to one neighbour.</summary>
        public TimeSpan RegistrySyncInterval { get; init; } = TimeSpan.FromSeconds(1);
        /// <summary>How long an unanswered registry offer to a neighbour counts as in flight (one at a time per neighbour).</summary>
        public TimeSpan RegistrySyncTimeout { get; init; } = TimeSpan.FromSeconds(5);
    }

    /// <summary>
    /// Relaying for a partial mesh (PLAN-Swarm, "Relaying", reviewed by Data 2026-11-29). An origin signs a
    /// <see cref="SwarmRelayEnvelope"/>; every member that accepts it delivers it and floods it to its other sessions while hops remain.
    /// <list type="bullet">
    /// <item>Receive order: decode; per-origin rate cap (dropped before signature work); seen window (duplicate dropped); wrong hive and
    /// bad signature CLOSE the forwarding session (it is broken or hostile); clock skew outside S is dropped; an origin that is not a
    /// member, or lacks the inner type's role, in THIS member's registry is DROPPED, and an unknown origin starts a registry sync with
    /// that neighbour, because the forwarder may hold a different registry and is not at fault (Data's review a).</item>
    /// <item>Forward before deliver, adding this member's holding time (receipt to forward, on its monotonic clock) to AgeMs, so a slow
    /// handler does not age the message for everyone downstream.</item>
    /// <item>Cost: every accepted relay goes to every other session, O(N x links) sends per message (Data's review c). Fine for a small
    /// trusted hive; the per-origin rate cap keeps a buggy member from melting the mesh.</item>
    /// </list>
    /// Every member that relays must attach a relayer to every session (a session without the type-17 handler closes UnknownType).
    /// </summary>
    public sealed class SwarmRelayer
    {
        private readonly IPortableCrypto _crypto;
        private readonly SwarmKey _deviceKey;
        private readonly RegistryVerifier _verifier;
        private readonly TimeProvider _time;
        private readonly List<SwarmSession> _sessions = new();
        private readonly Dictionary<ushort, (SwarmRole MinRole, Func<SwarmRelayed, Task> Handler)> _handlers = new();
        // Seen window: key -> (IssuedAt, receipt timestamp); insertion order for expiry and size eviction.
        private readonly Dictionary<string, long> _seen = new();
        private readonly Queue<(string Key, long IssuedAt, long SeenAt)> _seenOrder = new();
        private long _seenFloorIssuedAt = long.MinValue;
        private readonly Dictionary<string, (double Tokens, long At)> _buckets = new();
        private readonly Dictionary<SwarmSession, long> _lastOffer = new();

        /// <summary>The settings.</summary>
        public SwarmRelayOptions Options { get; }

        /// <summary>Raised for every received relay that was not delivered, with the rule that stopped it.</summary>
        public event Action<RelayDecision, SwarmRelayEnvelope?>? OnDropped;

        /// <summary>
        /// Raised (outside any lock) after a registry pushed by a neighbour verified and was adopted. The application calls
        /// OnRegistryChanged on its sessions and coordinator, as after any registry change.
        /// </summary>
        public event Action? OnRegistryAdopted;

        /// <summary>Creates a relayer. Refuses <c>SeenWindow &lt; MaxSkew</c> (PLAN-Swarm: W &gt;= S always holds).</summary>
        public SwarmRelayer(IPortableCrypto crypto, SwarmKey deviceKey, RegistryVerifier verifier, SwarmRelayOptions? options = null, TimeProvider? timeProvider = null)
        {
            Options = options ?? new SwarmRelayOptions();
            if (Options.SeenWindow < Options.MaxSkew) throw new ArgumentException("SeenWindow must be at least MaxSkew (W >= S).", nameof(options));
            if (Options.MaxHops < 0 || Options.MaxHops > 255) throw new ArgumentOutOfRangeException(nameof(options), "MaxHops must be 0 to 255.");
            if (Options.MaxSeenEntries < 1 || Options.PerOriginRatePerSecond <= 0 || Options.PerOriginBurst < 1) throw new ArgumentOutOfRangeException(nameof(options));
            if (!deviceKey.CanSign) throw new ArgumentException("The device key must hold its private key.", nameof(deviceKey));
            _crypto = crypto;
            _deviceKey = deviceKey;
            _verifier = verifier;
            _time = timeProvider ?? TimeProvider.System;
        }

        /// <summary>
        /// Registers the handler for an application inner type (<see cref="SwarmSession.FirstApplicationType"/> and up), with the
        /// minimum role its ORIGIN must hold. Register before the first relay arrives.
        /// </summary>
        public void Register(ushort innerType, SwarmRole minimumOriginRole, Func<SwarmRelayed, Task> handler)
        {
            if (innerType < SwarmSession.FirstApplicationType) throw new ArgumentOutOfRangeException(nameof(innerType), "Service inner types are registered by Swarm's services.");
            lock (_handlers) { if (!_handlers.TryAdd(innerType, (minimumOriginRole, handler))) throw new InvalidOperationException($"Inner type {innerType} already has a handler."); }
        }

        // A Swarm service as the inner type (the lease): the origin's role comes from the one table.
        internal void RegisterService(ushort innerType, Func<SwarmRelayed, Task> handler)
        {
            if (!SwarmServiceTypes.MinimumRole.TryGetValue(innerType, out var role)) throw new InvalidOperationException($"Service type {innerType} has no row in SwarmServiceTypes.MinimumRole.");
            lock (_handlers) { if (!_handlers.TryAdd(innerType, (role, handler))) throw new InvalidOperationException($"Inner type {innerType} already has a handler."); }
        }

        /// <summary>Adds a session (call before <see cref="SwarmSession.Start"/>): registers the relay and registry-sync handlers.</summary>
        public void Attach(SwarmSession session)
        {
            session.RegisterService(SwarmServiceTypes.Relay, m => OnRelayAsync(session, m.Payload));
            // A connector's SwarmRegistrySync may own registry sync on this session already (handshake v4); it answers the same
            // offers and pushes, so the relayer leaves it there (a type registers once).
            if (!session.HasHandler(SwarmServiceTypes.RegistrySync))
                session.RegisterService(SwarmServiceTypes.RegistrySync, m => OnRegistrySyncAsync(session, m.Payload));
            lock (_sessions) _sessions.Add(session);
            _ = session.Closed.ContinueWith(_ => { lock (_sessions) { _sessions.Remove(session); _lastOffer.Remove(session); _offerInFlight.Remove(session); } }, TaskScheduler.Default);
        }

        /// <summary>Originates a relay from this device and sends it on every session. Returns its MsgId.</summary>
        public async Task<byte[]> PublishAsync(ushort innerType, byte[] payload)
        {
            if (payload.Length > SwarmRelayEnvelope.MaxPayloadBytes) throw new ArgumentException("Payload too large for a relay.", nameof(payload));
            var msgId = RandomNumberGenerator.GetBytes(16);
            var env = await SwarmRelayEnvelope.CreateSignedAsync(_deviceKey, _verifier.HiveId, msgId, _time.GetUtcNow().ToUnixTimeMilliseconds(), innerType, payload);
            lock (_seen) RememberLocked(Key(env), env.IssuedAtUnixMs);
            await SendToAsync(Targets(except: null), env.ToWire());
            return msgId;
        }

        private async Task OnRelayAsync(SwarmSession from, byte[] wire)
        {
            var receivedAt = _time.GetTimestamp();
            SwarmRelayEnvelope env;
            try { env = SwarmRelayEnvelope.FromWire(wire); }
            catch (CanonicalFormatException) { Drop(RelayDecision.Malformed, null); throw new InvalidDataException("malformed relay"); }

            if (!env.HiveId.AsSpan().SequenceEqual(_verifier.HiveId)) { Drop(RelayDecision.WrongHive, env); throw new InvalidDataException("relay refused: WrongHive"); }
            if (env.Origin.AsSpan().SequenceEqual(_deviceKey.PublicKey)) { Drop(RelayDecision.Own, env); return; }
            if (!TakeToken(env.Origin)) { Drop(RelayDecision.RateLimited, env); return; }
            var key = Key(env);
            lock (_seen) { ExpireLocked(); if (_seen.ContainsKey(key)) { Drop(RelayDecision.Duplicate, env); return; } }

            // The signature is checked over the bytes WE re-encode. A bad one is the forwarder's fault: close its session.
            if (!await SwarmKey.VerifyAsync(_crypto, env.Origin, env.ToSignedBytes(), env.Signature)) { Drop(RelayDecision.BadSignature, env); throw new InvalidDataException("relay refused: BadSignature"); }

            var now = _time.GetUtcNow().ToUnixTimeMilliseconds();
            if (Math.Abs(now - env.IssuedAtUnixMs) > Options.MaxSkew.TotalMilliseconds) { Drop(RelayDecision.OutsideSkew, env); return; }

            // Authorization is on the ORIGIN, in THIS member's registry. A failure only drops: the forwarder may hold another
            // registry. Checked BEFORE the message is recorded as seen, so a copy that arrives after a registry sync is still delivered.
            var reg = _verifier.Current;
            (SwarmRole MinRole, Func<SwarmRelayed, Task> Handler) h;
            bool known;
            lock (_handlers) known = _handlers.TryGetValue(env.InnerType, out h);
            // Without a local handler, a service inner type still has its row in the one table; an application type with no handler
            // here is forwarded on behalf of members that do handle it, and must at least come from a member.
            var minRole = known ? h.MinRole : SwarmServiceTypes.MinimumRole.TryGetValue(env.InnerType, out var sr) ? sr : SwarmRole.Worker;
            if (reg == null || !reg.HasRole(env.Origin, SwarmRole.Worker)) { Drop(RelayDecision.OriginUnknown, env); _ = OfferRegistryAsync(from); return; }
            if (!reg.HasRole(env.Origin, minRole)) { Drop(RelayDecision.OriginRoleTooLow, env); return; }

            lock (_seen)
            {
                // Anything issued before the oldest entry the bounded window still holds could be a replay it no longer remembers.
                if (env.IssuedAtUnixMs <= _seenFloorIssuedAt) { Drop(RelayDecision.OutsideSkew, env); return; }
                if (!_seen.TryAdd(key, env.IssuedAtUnixMs)) { Drop(RelayDecision.Duplicate, env); return; }
                _seenOrder.Enqueue((key, env.IssuedAtUnixMs, _time.GetTimestamp()));
                EvictOverflowLocked();
            }

            // Forward first, with this member's holding time added, then deliver.
            if (env.Hops + 1 <= Options.MaxHops) _ = ForwardAsync(env, from, receivedAt);
            if (!known) { Drop(RelayDecision.NoHandler, env); return; }
            await h.Handler(new SwarmRelayed(env.Origin, env.MsgId, env.InnerType, env.Payload, env.Hops, env.AgeMs, from));
        }

        // Test hook: hold each relay this long before forwarding it (a slow or busy forwarder). The hold counts toward AgeMs.
        internal TimeSpan ForwardDelay { get; set; }

        private async Task ForwardAsync(SwarmRelayEnvelope env, SwarmSession from, long receivedAt)
        {
            if (ForwardDelay > TimeSpan.Zero) await Task.Delay(ForwardDelay, _time);
            var held = (uint)Math.Min(uint.MaxValue - (long)env.AgeMs, (long)_time.GetElapsedTime(receivedAt).TotalMilliseconds);
            var fwd = env with { Hops = (byte)(env.Hops + 1), AgeMs = env.AgeMs + held };
            await SendToAsync(Targets(except: from), fwd.ToWire());
        }

        // Registry sync (the messages: RegistryExchange), for sessions no SwarmRegistrySync is attached to.
        private async Task OnRegistrySyncAsync(SwarmSession from, byte[] payload)
        {
            var push = RegistryExchange.Read(payload);
            var mine = _verifier.Current;
            if (push.Kind == RegistryExchange.KindOffer)
            {
                // A neighbour before handshake 5 may have a relayer that knows only the plain push: anything else closes its session.
                if (mine != null && mine.Seq > push.OfferedSeq)
                    await SendSyncAsync(from, from.PeerVersion >= RegistryExchange.ProofVersion ? RegistryExchange.Push(_verifier, from.PeerVersion)
                        : new CanonicalWriter().U8(RegistryExchange.KindPush).Bytes(mine.ToWire()).ToArray());
                else if (mine == null || mine.Seq < push.OfferedSeq) await OfferRegistryAsync(from); // theirs is newer: let them push it
                return;
            }
            // The neighbour answered: our offer to it is no longer in flight.
            lock (_sessions) _offerInFlight.Remove(from);
            if (push.Links.Count > SwarmRegistrySync.MaxLinks) return;
            // A pushed registry is verified by the same rules as any other; a stale or invalid one is simply not adopted.
            await RegistryExchange.ApplyPushAsync(_verifier, push);
            if (!ReferenceEquals(_verifier.Current, mine)) OnRegistryAdopted?.Invoke();
        }

        // At most ONE offer in flight per neighbour, and at most one per RegistrySyncInterval (Data's review of e0c5443). An
        // unauthorized relay is never recorded as seen, so every flooded copy re-runs authorization; without this bound each copy
        // would fire its own sync at its forwarder (up to N per bad relay). An offer stays in flight until that neighbour pushes,
        // or RegistrySyncTimeout passes (it may hold nothing newer and never push).
        private Task OfferRegistryAsync(SwarmSession to)
        {
            var now = _time.GetTimestamp();
            lock (_sessions)
            {
                if (_lastOffer.TryGetValue(to, out var last))
                {
                    var since = _time.GetElapsedTime(last, now);
                    if (since < Options.RegistrySyncInterval) return Task.CompletedTask;
                    if (_offerInFlight.Contains(to) && since < Options.RegistrySyncTimeout) return Task.CompletedTask;
                }
                _lastOffer[to] = now;
                _offerInFlight.Add(to);
            }
            Interlocked.Increment(ref _registryOffersSent);
            return SendSyncAsync(to, RegistryExchange.Offer(_verifier.Current?.Seq ?? 0));
        }

        private readonly HashSet<SwarmSession> _offerInFlight = new();
        private int _registryOffersSent;

        // Test hook: how many registry offers this relayer has sent.
        internal int RegistryOffersSent => Volatile.Read(ref _registryOffersSent);

        private static async Task SendSyncAsync(SwarmSession to, byte[] payload)
        {
            try { await to.SendServiceAsync(SwarmServiceTypes.RegistrySync, payload, SwarmChannelKind.Control); } catch (InvalidOperationException) { }
        }

        private SwarmSession[] Targets(SwarmSession? except)
        {
            lock (_sessions) return _sessions.Where(s => !s.Closed.IsCompleted && !ReferenceEquals(s, except)).ToArray();
        }

        private static Task SendToAsync(SwarmSession[] targets, byte[] wire) =>
            Task.WhenAll(targets.Select(async s =>
            {
                try { await s.SendServiceAsync(SwarmServiceTypes.Relay, wire, SwarmChannelKind.Control); } catch (InvalidOperationException) { }
            }));

        private bool TakeToken(byte[] origin)
        {
            var k = Convert.ToHexString(origin);
            var now = _time.GetTimestamp();
            lock (_buckets)
            {
                var (tokens, at) = _buckets.TryGetValue(k, out var b) ? b : (Options.PerOriginBurst, now);
                tokens = Math.Min(Options.PerOriginBurst, tokens + _time.GetElapsedTime(at, now).TotalSeconds * Options.PerOriginRatePerSecond);
                if (tokens < 1) { _buckets[k] = (tokens, now); return false; }
                _buckets[k] = (tokens - 1, now);
                return true;
            }
        }

        private static string Key(SwarmRelayEnvelope e) => Convert.ToHexString(e.Origin) + Convert.ToHexString(e.MsgId);

        // Called under lock(_seen).
        private void RememberLocked(string key, long issuedAt)
        {
            if (_seen.TryAdd(key, issuedAt)) { _seenOrder.Enqueue((key, issuedAt, _time.GetTimestamp())); EvictOverflowLocked(); }
        }

        private void ExpireLocked()
        {
            var now = _time.GetTimestamp();
            while (_seenOrder.Count > 0 && _time.GetElapsedTime(_seenOrder.Peek().SeenAt, now) > Options.SeenWindow)
                _seen.Remove(_seenOrder.Dequeue().Key);
        }

        private void EvictOverflowLocked()
        {
            while (_seen.Count > Options.MaxSeenEntries && _seenOrder.Count > 0)
            {
                var (k, issued, _) = _seenOrder.Dequeue();
                _seen.Remove(k);
                if (issued > _seenFloorIssuedAt) _seenFloorIssuedAt = issued;
            }
        }

        private void Drop(RelayDecision d, SwarmRelayEnvelope? e) => OnDropped?.Invoke(d, e);
    }
}
