using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Registry;

namespace SpawnDev.Swarm.Transport
{
    /// <summary>
    /// Pushes registry changes over OPEN sessions (PLAN-Swarm 2d; Lore, Data). Before this a newer registry (a new device, a new
    /// co-owner, a revocation) reached a member only at its next handshake. Whenever this device ADOPTS something newer (a
    /// registry, a root rotation) it pushes {rotation chain with era registries, current registry} to every attached session; a
    /// member that adopts it pushes on in turn, so each change floods once and stops. A newly raised fork is forwarded once, so
    /// it surfaces hive-wide. Only sessions whose peer announced handshake version 4 or later are attached: an older peer would
    /// close the session on the unknown service type. <see cref="SwarmConnector"/> attaches every session it makes; attach
    /// sessions you make yourself (<see cref="SwarmLink"/>) before <see cref="SwarmSession.Start"/>.
    /// </summary>
    public sealed class SwarmRegistrySync : IDisposable
    {
        /// <summary>The oldest peer handshake version that understands registry pushes.</summary>
        public const ushort MinimumPeerVersion = 4;

        /// <summary>The most rotation links one push may carry (each costs a signature check).</summary>
        public const int MaxLinks = 64;

        private const byte KindOffer = 1, KindPush = 2, KindPushWithChain = 3;

        private readonly RegistryVerifier _verifier;
        private readonly byte[] _self;
        private readonly object _lock = new();
        private readonly Dictionary<SwarmSession, PeerBudget> _sessions = new();
        private bool _removed;
        private long _dropped;

        private sealed class PeerBudget
        {
            public DateTime WindowStart = DateTime.UtcNow;
            public int NonAdopting;
        }

        /// <summary>
        /// Pushes from one peer that do not end in an adoption here (stale, unauthorised, unverifiable), allowed per minute; after that
        /// further pushes from it are dropped before any verification until the minute is up. A push that adopts is never charged.
        /// A push whose signature does not verify closes the session (Data).
        /// </summary>
        public int NonAdoptingPushesPerMinute { get; init; } = 30;

        /// <summary>Pushes dropped by the per-peer budget or the link cap.</summary>
        public long DroppedPushes => Interlocked.Read(ref _dropped);

        /// <summary>
        /// Raised once when an adopted registry no longer lists THIS device (removed or revoked): the app should close its sessions
        /// and tell the person "this device was removed from the hive" (Data).
        /// </summary>
        public event Action? RemovedFromHive;

        /// <summary>Creates the sync for this device (<paramref name="devicePublicKey"/>) over <paramref name="verifier"/>.</summary>
        public SwarmRegistrySync(RegistryVerifier verifier, byte[] devicePublicKey)
        {
            _verifier = verifier;
            _self = (byte[])devicePublicKey.Clone();
            _verifier.Accepted += OnAdopted;
            _verifier.RootRotated += OnRotated;
            _verifier.RotationConflicted += OnConflict;
        }

        /// <summary>
        /// Adds a session (before <see cref="SwarmSession.Start"/>) when its peer understands pushes (handshake version 4 or later) and
        /// no other component owns registry sync on it. Returns whether it was attached.
        /// </summary>
        public bool Attach(SwarmSession session)
        {
            if (session.PeerVersion < MinimumPeerVersion) return false;
            if (session.HasHandler(SwarmServiceTypes.RegistrySync)) return false;
            session.RegisterService(SwarmServiceTypes.RegistrySync, m => OnSyncAsync(session, m.Payload));
            lock (_lock) _sessions[session] = new PeerBudget();
            _ = session.Closed.ContinueWith(_ => { lock (_lock) _sessions.Remove(session); }, TaskScheduler.Default);
            return true;
        }

        private SwarmSession[] Open()
        {
            lock (_lock) return _sessions.Keys.Where(s => !s.Closed.IsCompleted).ToArray();
        }

        private void OnAdopted(SwarmRegistry registry)
        {
            if (!registry.HasRole(_self, SwarmRole.Worker))
            {
                bool first;
                lock (_lock) { first = !_removed; _removed = true; }
                if (!first) return;
                // Pass the registry that removes this device on before going (Lore, 2026-12-01). An owner leaving its hive signs
                // a registry without its own device and adopts it HERE first: without this push its sessions closed at once and
                // no member learned it had left. Any device may forward a genuine registry (every receiver verifies it); the
                // connector closes this device's sessions after its RevocationGrace, so the push has time to leave.
                PushToAll(ChainAndRegistry(null));
                try { RemovedFromHive?.Invoke(); } catch { }
                return;
            }
            PushToAll(ChainAndRegistry(null));
        }

        private void OnRotated(RootRotation rotation) => PushToAll(ChainAndRegistry(null));

        // A newly raised fork: forward the rival once (this event fires once per conflict), so members that only talk to this one
        // learn of it too. Each receiver judges the rival in its own context.
        private void OnConflict(RotationConflict conflict)
        {
            var era = _verifier.RotationLinks.FirstOrDefault(l => l.Rotation.OldRoot.AsSpan().SequenceEqual(conflict.Rival.OldRoot)).Era;
            PushToAll(ChainAndRegistry((conflict.Rival, era)));
        }

        private byte[] ChainAndRegistry((RootRotation Rotation, SwarmRegistry? Era)? only)
        {
            var links = only is { } one ? new List<(RootRotation Rotation, SwarmRegistry? Era)> { one } : _verifier.RotationLinks.ToList();
            return new CanonicalWriter().U8(KindPushWithChain)
                .List(links, (w, l) => w.Bytes(l.Rotation.ToWire()).Bytes(l.Era?.ToWire() ?? Array.Empty<byte>()))
                .Bytes(_verifier.Current?.ToWire() ?? Array.Empty<byte>())
                .ToArray();
        }

        private void PushToAll(byte[] payload)
        {
            foreach (var s in Open()) _ = SendAsync(s, payload);
        }

        private static async Task SendAsync(SwarmSession to, byte[] payload)
        {
            try { await to.SendServiceAsync(SwarmServiceTypes.RegistrySync, payload, SwarmChannelKind.Control); }
            catch (InvalidOperationException) { } // the session closed meanwhile
        }

        private async Task OnSyncAsync(SwarmSession from, byte[] payload)
        {
            byte kind;
            ulong offeredSeq = 0;
            byte[]? registryWire = null;
            List<(byte[] Rotation, byte[] Era)>? links = null;
            try
            {
                var r = new CanonicalReader(payload, maxLength: 4 * 1024 * 1024);
                kind = r.U8();
                switch (kind)
                {
                    case KindOffer: offeredSeq = r.U64(); break;
                    case KindPush: registryWire = r.Bytes(); break;
                    case KindPushWithChain:
                        links = r.List(x => (Rotation: x.Bytes(), Era: x.Bytes()));
                        registryWire = r.Bytes();
                        break;
                    default: throw new CanonicalFormatException($"Unknown registry sync kind {kind}.");
                }
                r.End();
            }
            catch (CanonicalFormatException) { throw new InvalidDataException("malformed registry sync"); }

            if (kind == KindOffer)
            {
                // The relayer's offer: answer with what this device holds when it is newer, or offer back when theirs is.
                var mine = _verifier.Current;
                if (mine != null && mine.Seq > offeredSeq) await SendAsync(from, ChainAndRegistry(null));
                else if (mine == null || mine.Seq < offeredSeq)
                    await SendAsync(from, new CanonicalWriter().U8(KindOffer).U64(mine?.Seq ?? 0).ToArray());
                return;
            }

            // Every push that does not END in an adoption counts against the peer's budget, whatever stopped it (cheap reject,
            // unauthorised signer, NeedRegistry...), and an exhausted budget drops pushes before any verification. Otherwise a push
            // that claims a newer seq passes the cheap check and costs full signature work for free, again and again (Data).
            if (Exhausted(from)) { Interlocked.Increment(ref _dropped); return; }
            if (links != null && links.Count > MaxLinks) { Interlocked.Increment(ref _dropped); Charge(from); return; }
            if (!MayAdopt(links, registryWire)) { Charge(from); return; }

            var before = Snapshot();
            var badSignature = false;
            if (links != null)
            {
                // A device pinned after a takeover takes the part of the chain that leads to its pin as history (Lore).
                var history = await _verifier.AcceptHistoryAsync(links);
                foreach (var (rotationWire, eraWire) in links.Skip(history))
                {
                    if (eraWire.Length > 0)
                    {
                        SwarmRegistry era;
                        try { era = SwarmRegistry.FromWire(eraWire); } catch (CanonicalFormatException) { throw new InvalidDataException("malformed registry sync"); }
                        if (_verifier.Current == null || _verifier.Current.Seq < era.Seq)
                            badSignature |= await _verifier.AcceptAsync(eraWire) == RegistryDecision.BadSignature;
                    }
                    badSignature |= await _verifier.AcceptRootRotationAsync(rotationWire, eraWire) == RegistryDecision.BadSignature;
                }
            }
            if (registryWire is { Length: > 0 }) badSignature |= await _verifier.AcceptAsync(registryWire) == RegistryDecision.BadSignature;
            // A signature that does not verify is not staleness: the peer is misbehaving, so the session ends now (Data). (An
            // unauthorised signer is only budgeted: a peer on another takeover branch can legitimately send one.)
            if (badSignature) { from.Close(); return; }
            if (Snapshot() == before) Charge(from);
            // Adoption raises Accepted / RootRotated (and a new fork RotationConflicted), which pushes on: the flood is driven by
            // adoption only, so a push that changes nothing goes no further.
        }

        private (ulong Seq, int Chain, bool Conflicted) Snapshot() => (_verifier.Current?.Seq ?? 0, _verifier.RotationChain.Count, _verifier.IsConflicted);

        // Cheap, before any signature check: could this push change anything here? A newer registry, or a rotation link this device
        // does not hold. Pushes that cannot are budgeted per peer.
        private bool MayAdopt(List<(byte[] Rotation, byte[] Era)>? links, byte[]? registryWire)
        {
            if (registryWire is { Length: > 0 })
            {
                try { if (SwarmRegistry.FromWire(registryWire).Seq > (_verifier.Current?.Seq ?? 0)) return true; }
                catch (CanonicalFormatException) { return false; }
            }
            if (links == null) return false;
            var mine = _verifier.RotationChain;
            foreach (var (rotationWire, _) in links)
            {
                try
                {
                    var rotation = RootRotation.FromWire(rotationWire);
                    if (!mine.Any(m => m.SameAs(rotation))) return true;
                }
                catch (CanonicalFormatException) { }
            }
            return false;
        }

        // The peer has used its budget of non-adopting pushes for the current minute.
        private bool Exhausted(SwarmSession from)
        {
            lock (_lock)
            {
                if (!_sessions.TryGetValue(from, out var budget)) return true;
                var now = DateTime.UtcNow;
                if (now - budget.WindowStart > TimeSpan.FromMinutes(1)) { budget.WindowStart = now; budget.NonAdopting = 0; }
                return budget.NonAdopting >= NonAdoptingPushesPerMinute;
            }
        }

        private void Charge(SwarmSession from)
        {
            lock (_lock) if (_sessions.TryGetValue(from, out var budget)) budget.NonAdopting++;
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            _verifier.Accepted -= OnAdopted;
            _verifier.RootRotated -= OnRotated;
            _verifier.RotationConflicted -= OnConflict;
        }
    }
}
