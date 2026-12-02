using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Relay;
using SpawnDev.Swarm.Transport;
using SpawnDev.SpawnJS.Cryptography;

namespace SpawnDev.Swarm.Coordination
{
    /// <summary>Why a received lease was accepted, ignored or refused. Each rule has its own value, so a test can prove which rule fired.</summary>
    public enum LeaseDecision
    {
        /// <summary>Accepted: it is now the current lease.</summary>
        Accepted,
        /// <summary>Not a valid canonical lease encoding.</summary>
        Malformed,
        /// <summary>For another hive.</summary>
        WrongHive,
        /// <summary>The signature does not verify over the re-encoded canonical bytes.</summary>
        BadSignature,
        /// <summary>A self-signed lease that did not come from the coordinator it names (v1 accepts leases on the direct link only).</summary>
        NotFromCoordinator,
        /// <summary>The named coordinator is not an active member with role Coordinator or higher in the current verified registry.</summary>
        CoordinatorNotEligible,
        /// <summary>An override signed by a key that is neither the pinned root nor an active owner in the current verified registry.</summary>
        SignerNotOwner,
        /// <summary>The lease's duration is above <see cref="SwarmCoordinator.MaxLeaseDuration"/>.</summary>
        DurationTooLong,
        /// <summary>
        /// Older than the current lease: a lower term; an equal term from a coordinator that ranks lower; a renewal that is not
        /// newer; or an override that does not raise the term. Normal during a race or after a partition; never fatal.
        /// </summary>
        Stale,
    }

    /// <summary>A change of coordinator or term, as this member sees it.</summary>
    public sealed record SwarmLeaseChange(ulong Term, byte[]? Coordinator, bool IsLocal);

    /// <summary>
    /// Term-and-lease coordination (PLAN-Swarm.md, "Coordination: term and lease"): at most one coordinator per term, chosen
    /// among authenticated, online members with role Coordinator or higher, ranked by registry Priority (higher first), then
    /// by device public key (lexicographically lower first).
    /// <list type="bullet">
    /// <item>The holder broadcasts a signed <see cref="SwarmLease"/> on every attached session and renews it every third of
    /// its duration. Each member times a lease on its OWN monotonic clock from the moment it receives it; wall clocks are never
    /// read, so a skewed clock cannot shorten or stretch a lease.</item>
    /// <item>A lease is accepted when its term is higher than the current one, or the term is equal and its coordinator ranks
    /// higher (two members claimed the same term at once: the higher rank wins on every member), or it is the current
    /// holder's renewal with a higher <see cref="SwarmLease.Renewal"/>. A partition that heals converges the same way: the
    /// higher term wins, and on an equal term the higher rank.</item>
    /// <item>When the current lease expires without renewal, the online eligible members claim <c>Term + 1</c> in rank order:
    /// the top-ranked at once, the member at rank position k after k x <see cref="ClaimStagger"/>. So a top-ranked member
    /// that looks online but has stopped renewing cannot stall the hive. Two claims of the same term resolve by rank.</item>
    /// <item>An owner may override: a lease at a higher term naming an eligible member, signed by an owner key
    /// (<see cref="OverrideAsync"/>). The named member then renews it under its own key.</item>
    /// <item>Revoking or demoting the coordinator in a verified registry ends its lease at once on every member that
    /// verifies that registry (<see cref="OnRegistryChanged"/>).</item>
    /// </list>
    /// <para>Every member of a hive must attach a coordinator to every session (or none may): a session without the lease
    /// handler closes with <see cref="SwarmCloseReason.UnknownType"/> on the first lease.</para>
    /// <para>Without <see cref="UseRelay"/> leases travel on direct links only, which assumes a full mesh. With it they travel as
    /// relays (<see cref="SwarmRelayer"/>), so a partial mesh works: a relayed lease is timed as already AgeMs + Hops x HopMargin old,
    /// and when it runs out the member waits one more renewal period ("renewal pending") before it may claim (Data's review b).</para>
    /// </summary>
    public sealed class SwarmCoordinator : IDisposable
    {
        /// <summary>The envelope type of a lease. Types 16 to 255 are reserved for Swarm's own services.</summary>
        public const ushort LeaseType = SwarmServiceTypes.Lease;

        /// <summary>The longest lease duration a member accepts.</summary>
        public static readonly TimeSpan MaxLeaseDuration = TimeSpan.FromMinutes(10);

        /// <summary>
        /// The measured default lease, 6 s (PLAN-Swarm open item 3): renewals every 2 s, so one lost renewal is survived, and a
        /// coordinator crash fails over in about 1.5 x 6 = 9 s. Measured on GATEGAMER: a browser coordinator in a hidden tab held a 6 s
        /// lease for 10 minutes with no lapse (renewal gaps median 2.0 s, max 3.6 s, least lease left 2.4 s); a killed desktop peer is
        /// detected in 6.0 s at the default heartbeat. A shorter lease fails over faster but is only safe where every eligible
        /// coordinator is a desktop process; never go below the worst renewal gap of the slowest eligible member.
        /// </summary>
        public static readonly TimeSpan DefaultLeaseDuration = TimeSpan.FromSeconds(6);

        private readonly IPortableCrypto _crypto;
        private readonly SwarmKey _deviceKey;
        private readonly RegistryVerifier _verifier;
        private readonly TimeProvider _time;
        private readonly SemaphoreSlim _gate = new(1, 1);
        private readonly List<SwarmSession> _sessions = new();
        private readonly CancellationTokenSource _stop = new();
        private Task? _loop;

        // The current lease and when THIS member received (or issued) it, on the monotonic clock.
        private SwarmLease? _current;
        private long _currentAt;
        // Set when a verified registry removes the current coordinator's eligibility: the lease is over now.
        private bool _currentVoid;
        private long _voidedAt;
        // The highest term this member has seen, so a claim never reuses a term even after the lease it came from was voided.
        private ulong _highestTerm;
        private long _startedAt;
        private long _lastRenewAt;
        // A relayed lease's grace: one renewal period of "renewal pending" before it counts as lost (0 for a direct lease).
        private long _currentGraceMs;
        private SwarmRelayer? _relayer;
        private long _hopMarginMs;

        /// <summary>How long a lease this member issues lasts. Renewed every third of this.</summary>
        public TimeSpan LeaseDuration { get; }

        /// <summary>
        /// After a lease expires, the member at rank position k (0 = top) waits k x this before claiming. Defaults to half
        /// the lease duration.
        /// </summary>
        public TimeSpan ClaimStagger { get; init; }

        /// <summary>How often the coordinator checks for expiry and renewal. Defaults to a twelfth of the lease duration.</summary>
        public TimeSpan TickInterval { get; init; }

        /// <summary>Raised (outside any lock) when the coordinator or the term changes, as this member sees it.</summary>
        public event Action<SwarmLeaseChange>? OnChanged;

        /// <summary>Raised for every received lease that was not accepted, with the rule that refused it.</summary>
        public event Action<LeaseDecision, SwarmLease?>? OnRejected;

        /// <summary>Creates a coordinator for this device with the measured <see cref="DefaultLeaseDuration"/> (6 s).</summary>
        /// <param name="crypto">The platform's crypto.</param>
        /// <param name="deviceKey">This device's key; it signs the leases this device issues.</param>
        /// <param name="verifier">The verifier holding the current verified registry (roles, priorities, owners).</param>
        /// <param name="timeProvider">The clock. Only its monotonic timestamp is read, never the wall clock.</param>
        public SwarmCoordinator(IPortableCrypto crypto, SwarmKey deviceKey, RegistryVerifier verifier, TimeProvider? timeProvider = null)
            : this(crypto, deviceKey, verifier, DefaultLeaseDuration, timeProvider)
        {
        }

        /// <summary>Creates a coordinator for this device.</summary>
        /// <param name="crypto">The platform's crypto.</param>
        /// <param name="deviceKey">This device's key; it signs the leases this device issues.</param>
        /// <param name="verifier">The verifier holding the current verified registry (roles, priorities, owners).</param>
        /// <param name="leaseDuration">How long a lease this member issues lasts. Every member of a hive should use the same value; see <see cref="DefaultLeaseDuration"/> for the measured default and when a shorter one is safe.</param>
        /// <param name="timeProvider">The clock. Only its monotonic timestamp is read, never the wall clock.</param>
        public SwarmCoordinator(IPortableCrypto crypto, SwarmKey deviceKey, RegistryVerifier verifier, TimeSpan leaseDuration, TimeProvider? timeProvider = null)
        {
            if (leaseDuration <= TimeSpan.Zero || leaseDuration > MaxLeaseDuration) throw new ArgumentOutOfRangeException(nameof(leaseDuration));
            if (!deviceKey.CanSign) throw new ArgumentException("The device key must hold its private key.", nameof(deviceKey));
            _crypto = crypto;
            _deviceKey = deviceKey;
            _verifier = verifier;
            _time = timeProvider ?? TimeProvider.System;
            LeaseDuration = leaseDuration;
            ClaimStagger = leaseDuration / 2;
            TickInterval = leaseDuration / 12;
        }

        /// <summary>The current coordinator's device key, or null when there is no valid lease.</summary>
        public byte[]? Coordinator
        {
            get { lock (_sessions) return IsValid(Now) ? (byte[])_current!.Coordinator.Clone() : null; }
        }

        /// <summary>The current term (the highest this member has accepted or claimed).</summary>
        public ulong Term { get { lock (_sessions) return _highestTerm; } }

        /// <summary>
        /// The registry this member's verifier holds now (its members and roles), or null before it holds one. For layers that need
        /// to know who MAY be in the hive, not only who is connected (SpawnDev.Hive's partial-view rule).
        /// </summary>
        public SwarmRegistry? Registry => _verifier.Current;

        /// <summary>True while this device holds a valid lease.</summary>
        public bool IsCoordinator
        {
            get { lock (_sessions) return IsValid(Now) && IsMe(_current!.Coordinator); }
        }

        /// <summary>
        /// Benches: how long the current lease has left as this member sees it (negative once lapsed), or null with no lease or a
        /// voided one. Sampled by PMT Bench.HiddenTabTimers to see how close a background tab's renewals come to expiry.
        /// </summary>
        internal TimeSpan? LeaseRemaining
        {
            get
            {
                lock (_sessions)
                {
                    if (_current == null || _currentVoid) return null;
                    return TimeSpan.FromMilliseconds(_current.DurationMs + _currentGraceMs) - _time.GetElapsedTime(_currentAt, Now);
                }
            }
        }

        private long Now => _time.GetTimestamp();
        private TimeSpan Since(long t) => _time.GetElapsedTime(t, Now);
        private bool IsMe(byte[] key) => key.AsSpan().SequenceEqual(_deviceKey.PublicKey);

        // Called under lock(_sessions).
        private bool IsValid(long now) =>
            _current != null && !_currentVoid && _time.GetElapsedTime(_currentAt, now) < TimeSpan.FromMilliseconds(_current.DurationMs + _currentGraceMs);

        /// <summary>
        /// Sends and receives leases as relays, for a partial mesh. Call before <see cref="Start"/>. Refuses a configuration where
        /// <c>MaxHops x hopMargin + maxExpectedAge</c> reaches a third of the lease (the renewal period): a relayed lease could then
        /// arrive already expired or lapse before the next renewal reaches the far end, and members would elect a new coordinator
        /// while the real one is alive (Data's review b).
        /// </summary>
        /// <param name="relayer">The relayer attached to the same sessions.</param>
        /// <param name="hopMargin">Time charged to a lease per hop on top of its measured age.</param>
        /// <param name="maxExpectedAge">The most holding time (AgeMs) a relayed lease is expected to collect end to end.</param>
        public void UseRelay(SwarmRelayer relayer, TimeSpan hopMargin, TimeSpan maxExpectedAge)
        {
            if (_loop != null) throw new InvalidOperationException("Call UseRelay before Start.");
            if (_relayer != null) throw new InvalidOperationException("UseRelay was already called.");
            if (hopMargin < TimeSpan.Zero || maxExpectedAge < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(hopMargin));
            var worst = hopMargin * relayer.Options.MaxHops + maxExpectedAge;
            if (worst >= LeaseDuration / 3)
                throw new ArgumentException($"MaxHops ({relayer.Options.MaxHops}) x hopMargin ({hopMargin.TotalMilliseconds:0} ms) + maxExpectedAge ({maxExpectedAge.TotalMilliseconds:0} ms) = {worst.TotalMilliseconds:0} ms must be below a third of the lease ({(LeaseDuration / 3).TotalMilliseconds:0} ms).");
            _relayer = relayer;
            _hopMarginMs = (long)hopMargin.TotalMilliseconds;
            relayer.RegisterService(LeaseType, OnRelayedLeaseAsync);
        }

        /// <summary>
        /// Adds a session: registers the lease handler (call before <see cref="SwarmSession.Start"/>), counts the peer as
        /// online while the session is open, and, when this device coordinates, sends it a fresh renewal.
        /// </summary>
        public void Attach(SwarmSession session)
        {
            session.RegisterService(LeaseType, m => OnLeaseMessageAsync(session, m));
            lock (_sessions) _sessions.Add(session);
            session.HeartbeatReceived += OnPeerHeartbeat;
            _ = session.Closed.ContinueWith(_ => { session.HeartbeatReceived -= OnPeerHeartbeat; lock (_sessions) _sessions.Remove(session); }, TaskScheduler.Default);
            _ = SendFreshRenewalAsync(session);
        }

        /// <summary>Starts the expiry and renewal loop. Until then this member only listens.</summary>
        public void Start()
        {
            if (_loop != null) return;
            _startedAt = Now;
            _loop = Task.Run(LoopAsync);
        }

        /// <summary>
        /// Call after the verifier accepts a new registry. A coordinator that lost eligibility (revoked, removed or demoted)
        /// loses its lease at once, here and on every member that verifies the same registry.
        /// </summary>
        public void OnRegistryChanged()
        {
            SwarmLeaseChange? change = null;
            lock (_sessions)
            {
                if (_current != null && !_currentVoid && !IsEligible(_current.Coordinator))
                {
                    _currentVoid = true;
                    _voidedAt = Now;
                    change = new SwarmLeaseChange(_highestTerm, null, false);
                }
            }
            if (change != null) OnChanged?.Invoke(change);
        }

        /// <summary>
        /// An owner override: signs, with <paramref name="ownerKey"/>, a lease at the next term naming <paramref name="member"/>,
        /// adopts it, and sends it on every attached session. The named member then renews it under its own key.
        /// </summary>
        public async Task OverrideAsync(SwarmKey ownerKey, byte[] member)
        {
            if (!IsOwnerKey(ownerKey.PublicKey)) throw new InvalidOperationException("The key is neither the pinned root nor an active owner in the current verified registry.");
            if (!IsEligible(member)) throw new InvalidOperationException("The member is not eligible to coordinate (role Coordinator or higher, not revoked).");
            SwarmLease lease;
            SwarmLeaseChange? change;
            await _gate.WaitAsync();
            try
            {
                ulong term;
                lock (_sessions) term = _highestTerm + 1;
                lease = await SwarmLease.CreateSignedAsync(ownerKey, _verifier.HiveId, term, 0, member, (uint)LeaseDuration.TotalMilliseconds);
                Adopt(lease, out change);
                if (IsMe(member)) lock (_sessions) _lastRenewAt = Now;
            }
            finally { _gate.Release(); }
            if (change != null) OnChanged?.Invoke(change);
            await BroadcastAsync(lease);
        }

        private async Task OnLeaseMessageAsync(SwarmSession from, SwarmMessage message)
        {
            SwarmLease lease;
            try { lease = SwarmLease.FromWire(message.Payload); }
            catch (CanonicalFormatException)
            {
                OnRejected?.Invoke(LeaseDecision.Malformed, null);
                // An authenticated peer that sends a malformed lease is broken or hostile: the handler's throw closes its session.
                throw new InvalidDataException("malformed lease");
            }
            var decision = await EvaluateAsync(lease, from.PeerDevicePublicKey, 0, false);
            if (decision == LeaseDecision.Accepted) return;
            OnRejected?.Invoke(decision, lease);
            // A wrong hive or a bad signature on the direct link is never a race: close the session (HandlerFailed).
            if (decision is LeaseDecision.WrongHive or LeaseDecision.BadSignature) throw new InvalidDataException($"lease refused: {decision}");
        }

        // A lease inside a relay. The relay's origin signature already verified; anything wrong with the LEASE is the origin's
        // fault, not the forwarding neighbour's, so it is refused and never thrown (a throw here would close the forwarder's session).
        private async Task OnRelayedLeaseAsync(SwarmRelayed r)
        {
            SwarmLease lease;
            try { lease = SwarmLease.FromWire(r.Payload); }
            catch (CanonicalFormatException) { OnRejected?.Invoke(LeaseDecision.Malformed, null); return; }
            var ageMs = (long)r.AgeMs + (long)r.Hops * _hopMarginMs;
            var decision = await EvaluateAsync(lease, r.Origin, ageMs, r.Hops > 0);
            if (decision != LeaseDecision.Accepted) OnRejected?.Invoke(decision, lease);
        }

        // sender: who signed the transport (the direct peer, or the relay's origin). ageMs: how old the lease already is on arrival.
        private async Task<LeaseDecision> EvaluateAsync(SwarmLease lease, byte[] sender, long ageMs, bool relayed)
        {
            if (!lease.HiveId.AsSpan().SequenceEqual(_verifier.HiveId)) return LeaseDecision.WrongHive;
            if (lease.DurationMs > MaxLeaseDuration.TotalMilliseconds) return LeaseDecision.DurationTooLong;
            if (!lease.IsOverride && !lease.Coordinator.AsSpan().SequenceEqual(sender)) return LeaseDecision.NotFromCoordinator;
            if (lease.IsOverride && !IsOwnerKey(lease.Signer)) return LeaseDecision.SignerNotOwner;
            if (!IsEligible(lease.Coordinator)) return LeaseDecision.CoordinatorNotEligible;
            // The signature is checked over the bytes WE re-encode.
            if (!await SwarmKey.VerifyAsync(_crypto, lease.Signer, lease.ToSignedBytes(), lease.Signature)) return LeaseDecision.BadSignature;

            SwarmLeaseChange? change;
            bool renewNow;
            await _gate.WaitAsync();
            try
            {
                lock (_sessions)
                {
                    if (!IsNewer(lease)) return LeaseDecision.Stale;
                }
                Adopt(lease, out change, ageMs, relayed);
                // An override naming this device: take it up at once under our own key.
                renewNow = lease.IsOverride && IsMe(lease.Coordinator);
            }
            finally { _gate.Release(); }
            if (change != null) OnChanged?.Invoke(change);
            if (renewNow) await RenewAsync();
            return LeaseDecision.Accepted;
        }

        // Called under lock(_sessions). The acceptance rule; see the class summary.
        private bool IsNewer(SwarmLease lease)
        {
            if (lease.Term > _highestTerm) return true;
            if (lease.Term < _highestTerm) return false;
            if (lease.IsOverride) return false; // an override must raise the term
            // An equal term. _current is always at _highestTerm (Adopt only takes leases at or above it).
            if (_current == null) return false;
            if (_current.Coordinator.AsSpan().SequenceEqual(lease.Coordinator))
            {
                if (_currentVoid) return false; // a coordinator the registry ended cannot renew its way back
                return lease.Renewal > _current.Renewal;
            }
            // Another coordinator at this term: it replaces one the registry ended; otherwise two members claimed the same
            // term at once and the higher rank wins.
            return _currentVoid || Compare(lease.Coordinator, _current.Coordinator) < 0;
        }

        // Called under _gate.
        private void Adopt(SwarmLease lease, out SwarmLeaseChange? change, long ageMs = 0, bool relayed = false)
        {
            lock (_sessions)
            {
                var changed = _current == null || _currentVoid || _current.Term != lease.Term || !_current.Coordinator.AsSpan().SequenceEqual(lease.Coordinator) || !IsValid(Now);
                _current = lease;
                // Timed from when it was ISSUED as best this member can tell: receipt minus its age through the relays.
                _currentAt = Now - Math.Max(0, ageMs) * _time.TimestampFrequency / 1000;
                _currentGraceMs = relayed ? lease.DurationMs / 3 : 0;
                _currentVoid = false;
                if (lease.Term > _highestTerm) _highestTerm = lease.Term;
                change = changed ? new SwarmLeaseChange(lease.Term, (byte[])lease.Coordinator.Clone(), IsMe(lease.Coordinator)) : null;
            }
        }

        private async Task LoopAsync()
        {
            var ct = _stop.Token;
            while (!ct.IsCancellationRequested)
            {
                try { await Task.Delay(TickInterval, _time, ct); }
                catch (OperationCanceledException) { return; }
                try { await TickAsync(); }
                catch (Exception) when (!ct.IsCancellationRequested) { /* a failed send or sign is retried on the next tick */ }
            }
        }

        // Renewal is also checked on every heartbeat a peer sends (Seven, 2026-11-30). Measured: a coordinator in a background tab
        // held an L = 6 s lease, but its throttled ticks (~2 s) rounded each 2 s renewal up to the next tick, giving renewals
        // ~3 s apart (worst 5.2 s) and as little as 1.8 s of lease left, so one lost renewal would have lapsed it. Heartbeats
        // arrive as network events about every second even there, so the renewal stays near L/3.
        private int _heartbeatRenewRunning;

        private void OnPeerHeartbeat()
        {
            if (_loop == null || _stop.IsCancellationRequested) return;
            bool due;
            lock (_sessions) due = IsRenewalDue(Now);
            if (!due || Interlocked.Exchange(ref _heartbeatRenewRunning, 1) == 1) return;
            _ = Task.Run(async () =>
            {
                try { await RenewAsync(onlyIfDue: true); }
                catch (Exception) { /* retried on the next heartbeat or tick */ }
                finally { Volatile.Write(ref _heartbeatRenewRunning, 0); }
            });
        }

        // Called under lock(_sessions): we hold a valid lease, are still eligible, and a third of it has passed since the last renewal.
        private bool IsRenewalDue(long now) =>
            IsValid(now) && IsMe(_current!.Coordinator) && IsEligible(_deviceKey.PublicKey) && Since(_lastRenewAt) >= LeaseDuration / 3;

        private async Task TickAsync()
        {
            bool renew = false, claim = false;
            lock (_sessions)
            {
                var now = Now;
                if (IsValid(now))
                {
                    // Renew a lease we hold, every third of its duration, while we are still eligible.
                    if (IsRenewalDue(now)) renew = true;
                }
                else if (IsEligible(_deviceKey.PublicKey))
                {
                    // No valid lease: claim the next term when it is our turn by rank among the online eligible members.
                    TimeSpan expiredFor;
                    if (_current == null) expiredFor = Since(_startedAt) - LeaseDuration; // a member that just started listens for one lease duration first
                    else if (_currentVoid) expiredFor = Since(_voidedAt);                 // ended by the registry: over since then
                    else expiredFor = Since(_currentAt) - TimeSpan.FromMilliseconds(_current.DurationMs + _currentGraceMs);
                    if (expiredFor >= ClaimStagger * RankPosition()) claim = true;
                }
            }
            if (claim) await ClaimAsync();
            else if (renew) await RenewAsync(onlyIfDue: true);
        }

        private async Task ClaimAsync()
        {
            SwarmLease lease;
            SwarmLeaseChange? change;
            await _gate.WaitAsync();
            try
            {
                ulong term;
                lock (_sessions)
                {
                    if (IsValid(Now)) return; // a lease arrived while we waited
                    term = _highestTerm + 1;
                }
                lease = await SwarmLease.CreateSignedAsync(_deviceKey, _verifier.HiveId, term, 0, _deviceKey.PublicKey, (uint)LeaseDuration.TotalMilliseconds);
                lock (_sessions) if (IsValid(Now) || _highestTerm >= term) return;
                Adopt(lease, out change);
                lock (_sessions) _lastRenewAt = Now;
            }
            finally { _gate.Release(); }
            if (change != null) OnChanged?.Invoke(change);
            await BroadcastAsync(lease);
        }

        // Renews the lease this device holds (or was just named in by an override) and sends it on every session.
        private async Task RenewAsync(bool onlyIfDue = false)
        {
            var lease = await NextRenewalAsync(onlyIfDue);
            if (lease != null) await BroadcastAsync(lease);
        }

        private async Task<SwarmLease?> NextRenewalAsync(bool onlyIfDue = false)
        {
            await _gate.WaitAsync();
            try
            {
                SwarmLease cur;
                lock (_sessions)
                {
                    if (!IsValid(Now) || !IsMe(_current!.Coordinator)) return null;
                    // The tick and a heartbeat may both have seen a renewal due: only the first renews.
                    if (onlyIfDue && !IsRenewalDue(Now)) return null;
                    cur = _current;
                }
                var next = await SwarmLease.CreateSignedAsync(_deviceKey, _verifier.HiveId, cur.Term, cur.Renewal + 1, _deviceKey.PublicKey, (uint)LeaseDuration.TotalMilliseconds);
                lock (_sessions)
                {
                    if (!ReferenceEquals(_current, cur) || _currentVoid) return null; // superseded while signing
                    _current = next;
                    _currentAt = Now;
                    _currentGraceMs = 0;
                    _lastRenewAt = Now;
                }
                return next;
            }
            finally { _gate.Release(); }
        }

        // A session that joins while we coordinate gets a fresh renewal at once, rather than waiting for the next one.
        private async Task SendFreshRenewalAsync(SwarmSession session)
        {
            try
            {
                if (!IsCoordinator) return;
                var lease = await NextRenewalAsync();
                if (lease == null) return;
                await BroadcastAsync(lease);
            }
            catch { }
        }

        private async Task BroadcastAsync(SwarmLease lease)
        {
            if (_relayer != null)
            {
                // Relayed: every member reaches every other through the flood, with the age and hops it took.
                try { await _relayer.PublishAsync(LeaseType, lease.ToWire()); } catch (InvalidOperationException) { }
                return;
            }
            SwarmSession[] targets;
            lock (_sessions) targets = _sessions.Where(s => !s.Closed.IsCompleted).ToArray();
            var wire = lease.ToWire();
            await Task.WhenAll(targets.Select(async s =>
            {
                // A session that closes mid-send is no longer a target; the lease reaches the rest.
                try { await s.SendServiceAsync(LeaseType, wire, SwarmChannelKind.Control); } catch (InvalidOperationException) { }
            }));
        }

        // The member's rank position among the online eligible members (0 = top). Called under lock(_sessions).
        private int RankPosition()
        {
            var me = _deviceKey.PublicKey;
            // Until this member has heard ANY lease it counts every eligible member the registry ranks above it, connected or not, so a
            // member that started before meeting anyone waits for them instead of claiming alone. Before this it ranked itself first
            // among the zero members it could see and planned the hive alone, while the real coordinator was planning it too: Data's
            // 3-machine M2 (2026-12-01) saw a share of the whole device sent that way, over-committing it. Once a lease has been heard
            // the rank is among ONLINE members again, so an offline top member cannot stall the hive. A truly lone member still
            // claims, k x ClaimStagger later.
            if (_current == null && _verifier.Current is { } reg)
                return reg.Members.Count(m => !IsMe(m.DevicePublicKey) && IsEligible(m.DevicePublicKey) && Compare(m.DevicePublicKey, me) < 0);
            var position = 0;
            var seen = new HashSet<string>();
            foreach (var s in _sessions)
            {
                if (s.Closed.IsCompleted) continue;
                var peer = s.PeerDevicePublicKey;
                if (!seen.Add(Convert.ToHexString(peer)) || IsMe(peer) || !IsEligible(peer)) continue;
                if (Compare(peer, me) < 0) position++;
            }
            return position;
        }

        /// <summary>
        /// Rank order: negative when <paramref name="a"/> ranks higher than <paramref name="b"/>. Higher registry Priority
        /// first, then the lexicographically lower device public key.
        /// </summary>
        private int Compare(byte[] a, byte[] b)
        {
            var reg = _verifier.Current;
            int pa = reg?.Members.FirstOrDefault(m => m.DevicePublicKey.AsSpan().SequenceEqual(a))?.Priority ?? -1;
            int pb = reg?.Members.FirstOrDefault(m => m.DevicePublicKey.AsSpan().SequenceEqual(b))?.Priority ?? -1;
            if (pa != pb) return pb.CompareTo(pa);
            return a.AsSpan().SequenceCompareTo(b);
        }

        private bool IsEligible(byte[] devicePublicKey) => _verifier.Current?.HasRole(devicePublicKey, SwarmRole.Coordinator) == true;

        private bool IsOwnerKey(byte[] key)
        {
            var reg = _verifier.Current;
            if (reg != null && reg.IsRevoked(key)) return false;
            return key.AsSpan().SequenceEqual(_verifier.PinnedRoot) || reg?.IsActiveOwner(key) == true;
        }

        /// <summary>Stops the loop. The lease this device holds (if any) simply lapses on the other members.</summary>
        public void Dispose()
        {
            _stop.Cancel();
        }
    }
}
