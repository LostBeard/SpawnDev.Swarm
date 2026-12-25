using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Registry;

namespace SpawnDev.Swarm.Transport
{
    /// <summary>
    /// Pushes registry changes over OPEN sessions (PLAN-Swarm 2d; Lore, Data). Before this a newer registry (a new device, a new
    /// co-owner, a revocation) reached a member only at its next handshake. Whenever this device ADOPTS something newer (a
    /// registry, a root rotation) it pushes {rotation chain with era registries, current registry, and from handshake version 5 what
    /// proves them: <see cref="RegistryVerifier.CurrentProof"/>} to every attached session; a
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
            _verifier.HistoryLearned += OnHistoryLearned;
        }

        /// <summary>
        /// Adds a session (before <see cref="SwarmSession.Start"/>) when its peer understands pushes (handshake version 4 or later) and
        /// no other component owns registry sync on it. Returns whether it was attached. What this device adopted after it exchanged
        /// registries with the peer in the handshake is sent now.
        /// </summary>
        public bool Attach(SwarmSession session)
        {
            if (session.PeerVersion < MinimumPeerVersion) return false;
            if (session.HasHandler(SwarmServiceTypes.RegistrySync)) return false;
            session.RegisterService(SwarmServiceTypes.RegistrySync, m => OnSyncAsync(session, m.Payload));
            lock (_lock) _sessions[session] = new PeerBudget();
            _ = session.Closed.ContinueWith(_ => { lock (_lock) _sessions.Remove(session); }, TaskScheduler.Default);
            CatchUp(session);
            return true;
        }

        // Only now, with the session in the list: whatever is adopted from here on is pushed to it, so nothing falls in between.
        private void CatchUp(SwarmSession session)
        {
            if (session.PeerKnows is not { } knows) return;
            if (knows.Lacks(_verifier, session.PeerVersion)) _ = SendAsync(session, RegistryExchange.Push(_verifier, session.PeerVersion));
            if (knows.NewConflict(_verifier) is { } conflict) _ = SendAsync(session, RegistryExchange.Push(_verifier, session.PeerVersion, Rival(conflict)));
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
                PushToAll(null);
                try { RemovedFromHive?.Invoke(); } catch { }
                return;
            }
            PushToAll(null);
        }

        private void OnRotated(RootRotation rotation) => PushToAll(null);

        // The same registry, and more of what it follows. Older peers have no use for it.
        private void OnHistoryLearned() => PushToAll(null, RegistryExchange.ProofVersion);

        // A newly raised fork: forward the rival once (this event fires once per conflict), so members that only talk to this one
        // learn of it too. Each receiver judges the rival in its own context.
        private void OnConflict(RotationConflict conflict) => PushToAll(Rival(conflict));

        private RegistryVerifier.ChainLink Rival(RotationConflict conflict)
        {
            var fork = _verifier.Links.FirstOrDefault(l => l.Rotation.OldRoot.AsSpan().SequenceEqual(conflict.Rival.OldRoot));
            return new RegistryVerifier.ChainLink(conflict.Rival, fork?.Era, fork?.EraProof ?? Array.Empty<SwarmRegistry>());
        }

        // Everything this device trusts, or only one link of the chain with the current registry, to every session.
        private void PushToAll(RegistryVerifier.ChainLink? only, ushort minimumVersion = MinimumPeerVersion)
        {
            // One encoding for each form in use, not one for each session.
            var forms = new Dictionary<bool, byte[]>();
            foreach (var s in Open())
            {
                if (s.PeerVersion < minimumVersion) continue;
                var withProof = s.PeerVersion >= RegistryExchange.ProofVersion;
                if (!forms.TryGetValue(withProof, out var payload)) forms[withProof] = payload = RegistryExchange.Push(_verifier, s.PeerVersion, only);
                _ = SendAsync(s, payload);
            }
        }

        private static async Task SendAsync(SwarmSession to, byte[] payload)
        {
            try { await to.SendServiceAsync(SwarmServiceTypes.RegistrySync, payload, SwarmChannelKind.Control); }
            catch (InvalidOperationException) { } // the session closed meanwhile
        }

        private async Task OnSyncAsync(SwarmSession from, byte[] payload)
        {
            var push = RegistryExchange.Read(payload);
            if (push.Kind == RegistryExchange.KindOffer)
            {
                // The relayer's offer: answer with what this device holds when it is newer, or offer back when theirs is.
                var mine = _verifier.Current;
                if (mine != null && mine.Seq > push.OfferedSeq) await SendAsync(from, RegistryExchange.Push(_verifier, from.PeerVersion));
                else if (mine == null || mine.Seq < push.OfferedSeq) await SendAsync(from, RegistryExchange.Offer(mine?.Seq ?? 0));
                return;
            }

            // Every push that does not END in an adoption counts against the peer's budget, whatever stopped it (cheap reject,
            // unauthorised signer, NeedRegistry...), and an exhausted budget drops pushes before any verification. Otherwise a push
            // that claims a newer seq passes the cheap check and costs full signature work for free, again and again (Data).
            if (Exhausted(from)) { Interlocked.Increment(ref _dropped); return; }
            if (push.Links.Count > MaxLinks) { Interlocked.Increment(ref _dropped); Charge(from); return; }
            if (!MayAdopt(push)) { Charge(from); return; }

            var before = Snapshot();
            var badSignature = await RegistryExchange.ApplyPushAsync(_verifier, push);
            // A signature that does not verify is not staleness: the peer is misbehaving, so the session ends now (Data). (An
            // unauthorised signer is only budgeted: a peer on another takeover branch can legitimately send one.)
            if (badSignature) { from.Close(); return; }
            var after = Snapshot();
            if (ReferenceEquals(after.Current, before.Current) && after.Chain == before.Chain && after.Conflicted == before.Conflicted && after.History == before.History) Charge(from);
            // Adoption raises Accepted / RootRotated (and a new fork RotationConflicted), which pushes on: the flood is driven by
            // adoption only, so a push that changes nothing goes no further.
        }

        private (SwarmRegistry? Current, int Chain, bool Conflicted, (int, int) History) Snapshot() => (_verifier.Current, _verifier.RotationChain.Count, _verifier.IsConflicted, _verifier.HistoryState);

        // Cheap, before any signature check: could this push change anything here? A newer registry, another one with the same number (two
        // owners signed at once), more of what the current one follows, or a rotation link this device does not hold. Pushes that cannot are
        // budgeted per peer.
        private bool MayAdopt(RegistryExchange.SyncMessage push)
        {
            if (push.Registry.Length > 0)
            {
                try
                {
                    var theirs = SwarmRegistry.FromWire(push.Registry);
                    if (_verifier.Current is not { } mineNow || theirs.Seq > mineNow.Seq || theirs.Seq == mineNow.Seq && !RegistryRef.Of(theirs).Is(RegistryRef.Of(mineNow))) return true;
                }
                catch (CanonicalFormatException) { return false; }
                if (push.History != null && _verifier.CanLearnFrom(push.History)) return true;
            }
            var mine = _verifier.RotationChain;
            foreach (var link in push.Links)
            {
                try
                {
                    var rotation = RootRotation.FromWire(link.Rotation);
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
            _verifier.HistoryLearned -= OnHistoryLearned;
        }
    }
}
