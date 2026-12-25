using System.Security.Cryptography;
using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Identity;
using SpawnDev.SpawnJS.Cryptography;

namespace SpawnDev.Swarm.Registry
{
    /// <summary>Why a registry or root rotation was accepted or rejected. Each rule has its own value, so a test can prove which rule fired.</summary>
    public enum RegistryDecision
    {
        /// <summary>Accepted.</summary>
        Accepted,
        /// <summary>The bytes are not a valid canonical encoding.</summary>
        Malformed,
        /// <summary>The hive id does not match this device's hive.</summary>
        WrongHive,
        /// <summary>
        /// The sequence is not greater than the current verified one, or it is equal and the current one stands (see
        /// <see cref="RegistryVerifier.RegistryForked"/>). For a rotation: it is the one already accepted.
        /// </summary>
        NotNewer,
        /// <summary>The signer is neither the pinned root nor an owner listed in the current verified registry.</summary>
        SignerNotAuthorized,
        /// <summary>The signer is revoked in the current verified registry, or is a root superseded by a takeover.</summary>
        SignerRevoked,
        /// <summary>The signature does not verify over the re-encoded canonical bytes.</summary>
        BadSignature,
        /// <summary>The registry would leave no owner.</summary>
        NoOwners,
        /// <summary>
        /// A takeover authorised by a registry this device does not have yet. A correctly signed self-promotion is held (a few per
        /// old root) and re-evaluated when a newer registry is accepted. Holding is a convenience, NOT delivery: the held set is
        /// bounded, and a co-owner added in that newer registry is not yet known here, so self-signed junk can crowd it out (Data).
        /// Delivery is the handshake's Rotations frame, which carries each rotation WITH its authorising registry, and every sync
        /// sends it again.
        /// </summary>
        NeedRegistry,
        /// <summary>
        /// A valid rotation out of a root this device already rotated away from, different from the one it accepted: a fork.
        /// <see cref="RegistryVerifier.RotationConflicted"/> is raised and nothing is re-pinned.
        /// </summary>
        Conflict,
        /// <summary>This device has an unresolved rotation conflict and accepts no registry or rotation until <see cref="RegistryVerifier.ResolveConflictAsync"/>.</summary>
        Conflicted,
        /// <summary>A rotation this device's owner refused when resolving a conflict.</summary>
        Refused,
    }

    /// <summary>
    /// Two valid rotations out of the same root (a fork): the one this device accepted first, and a rival. There is no safe
    /// automatic winner. A person picks on each device by comparing <see cref="RootRotation.ComparisonCode"/>s.
    /// </summary>
    public sealed record RotationConflict(RootRotation Accepted, RootRotation Rival);

    /// <summary>
    /// Two owners changed the hive while they could not reach each other. Only one change can stand: <see cref="Kept"/> is in force, or leads
    /// to what is, and <see cref="Dropped"/> is not. A change that was dropped has to be made again, on top of <see cref="RegistryVerifier.Current"/>, if it is
    /// still wanted. <see cref="Dropped"/> is only the NEWEST registry of its line: earlier ones, of the same owner or of another one, are
    /// dropped with it. So an owner's app that notes its own changes goes by <see cref="WasCurrent"/> and <see cref="LastCommonSeq"/>, not by
    /// who signed <see cref="Dropped"/>.
    /// </summary>
    /// <param name="Dropped">The newest registry of the line that was dropped.</param>
    /// <param name="Kept">The registry that stands in its place.</param>
    /// <param name="LastCommonSeq">
    /// The number of the last registry both lines share: every registry of the dropped line with a higher number is dropped. Null when it is
    /// not known for certain (the other registry came without its history: from a version before 0.3.17, or handed in by the app; or the
    /// lines parted further back than a device remembers). Never a guess: a number too low would repeat changes that are in force.
    /// </param>
    /// <param name="WasCurrent">
    /// True when this device followed the dropped line until now, so what it signed itself above <see cref="LastCommonSeq"/> is dropped. False when it
    /// holds the kept one and only heard of the other: nothing it signed is lost.
    /// </param>
    public sealed record RegistryFork(SwarmRegistry Dropped, SwarmRegistry Kept, ulong? LastCommonSeq, bool WasCurrent);

    /// <summary>Names one registry: its number and the SHA-256 of its signed bytes. Two owners can sign the same number, not the same id.</summary>
    internal readonly record struct RegistryRef(ulong Seq, byte[] Id)
    {
        public static RegistryRef Of(SwarmRegistry registry) => new(registry.Seq, SHA256.HashData(registry.ToSignedBytes()));
        public bool Is(RegistryRef other) => Seq == other.Seq && Id.AsSpan().SequenceEqual(other.Id);
    }

    /// <summary>
    /// Applies PLAN-Swarm.md's registry acceptance and root rotation rules. A device holds its hive id, its pinned root owner
    /// key, and its current verified registry (none before pairing completes). There is no "accept anything when empty"
    /// path: with no current registry, only the pinned root may sign.
    /// </summary>
    public sealed class RegistryVerifier
    {
        private readonly IPortableCrypto _crypto;
        private readonly SemaphoreSlim _gate = new(1, 1);

        // Accepted rotations in order, each with the registry that was current when it was accepted (its "era": what
        // authorised a takeover, and what a rival rotation out of the same root is judged against).
        private readonly List<ChainLink> _chain = new();
        // Roots superseded by a takeover: refused as signers of registries and rotations (no ping-pong), until a registry
        // signed by the pinned root lists them as an active owner again.
        private readonly List<byte[]> _superseded = new();
        // Rotations the owner refused when resolving a conflict: a record for the app (RefusedRotations). Enforcement is
        // _resolvedRoots, which refuses ANY other rotation out of a resolved root, the losers included.
        private readonly List<RootRotation> _refused = new();
        // Takeovers waiting for the registry that authorised them (NeedRegistry): only signature-checked self-promotions, at most
        // MaxPendingPerRoot per old root with distinct signers (a stranger cannot displace a held one; Data). Cleared when the pin moves.
        private readonly Dictionary<string, List<RootRotation>> _pending = new();
        private const int MaxPendingPerRoot = 4;
        // Old roots whose conflict an owner resolved: any other rotation out of them is refused with no new conflict, so a thief
        // holding an old root key cannot freeze the hive again and again (Data).
        private readonly List<byte[]> _resolvedRoots = new();
        // The last registry signed by the pinned root (restores re-verify from it).
        private SwarmRegistry? _anchor;
        // What proves Current to a device that does not know its signer yet (see ProofPath). Replaced whole, never changed in place.
        private ProofState _proof;
        // The last registries Current follows from, oldest first and ending in it, as far as this device knows. It travels with the registry,
        // so a device that holds one of the same number that is NOT among them knows its own was dropped (RegistryForked).
        // Only what is known: a registry that merely was current here before is not in it (see _unsettled).
        private List<RegistryRef> _history = new();
        // Registries that were current here until one came of which it was not known whether it follows them: a device that was let in
        // meanwhile knows only the registry it was let in with (Worf, 2026-12-25: an owner that met such a device first was never told
        // that its own change was gone). Settled by the first device that remembers more.
        private readonly List<Unsettled> _unsettled = new();
        private const int MaxUnsettled = 8;
        // Registries with Current's number that lost against it here: each is judged and reported once.
        private readonly List<byte[]> _rivals = new();
        private const int MaxRivals = 32;
        // The gate serializes changes; this lock lets readers outside the gate (exports, pushes) see each change whole.
        private readonly object _state = new();

        /// <summary>The most registries <see cref="CurrentProof"/> holds, and the most <see cref="AcceptAsync(byte[], IReadOnlyList{byte[]})"/> takes.</summary>
        public const int MaxProofLength = 32;

        /// <summary>The most entries of <see cref="History"/>.</summary>
        internal const int MaxHistory = 32;

        /// <summary>An accepted rotation, the registry current when it was accepted, and what proves that registry (as <see cref="CurrentProof"/>).</summary>
        internal sealed record ChainLink(RootRotation Rotation, SwarmRegistry? Era, IReadOnlyList<SwarmRegistry> EraProof);

        /// <param name="Registry">The registry that was current here.</param>
        /// <param name="History">What was known then of the line it is on.</param>
        /// <param name="Confirmed">
        /// A device said that the current registry follows it, and yet something it says is not so any more. That can be on purpose, or be what a
        /// device says that was removed by it: nobody signs a history. So another device's word against it still counts.
        /// </param>
        private sealed record Unsettled(SwarmRegistry Registry, IReadOnlyList<RegistryRef> History, bool Confirmed);

        /// <summary>
        /// <para><paramref name="Path"/>: registries, oldest first, ending in the current one. Each is acceptable to a device that holds
        /// the one before it, and the first is signed by the pinned root (or, right after a root rotation, is the registry that was
        /// current then).</para>
        /// <para><paramref name="Since"/>: for every key that may sign the next registry, the index in <paramref name="Path"/> of the
        /// registry from which on it could, without a break; -1 for the pinned root, which needs none. A registry signed by that key
        /// is acceptable to every device that holds that one or a newer one, so the path to it goes through there and no further:
        /// that keeps the path as short as the number of times an owner made an owner since the root last signed.</para>
        /// </summary>
        private sealed record ProofState(IReadOnlyList<SwarmRegistry> Path, IReadOnlyDictionary<string, int> Since);

        /// <summary>This device's hive id (derived from the original root; it survives root rotation).</summary>
        public byte[] HiveId { get; }

        /// <summary>The pinned root owner public key. It changes only through <see cref="AcceptRootRotationAsync(byte[], byte[])"/> or <see cref="ResolveConflictAsync"/>.</summary>
        public byte[] PinnedRoot { get; private set; }

        /// <summary>The current verified registry, or null before the first one is accepted.</summary>
        public SwarmRegistry? Current { get; private set; }

        /// <summary>The sequence of the last accepted root rotation (0 when none).</summary>
        public ulong RootRotationSeq { get; private set; }

        /// <summary>The accepted rotations, oldest first.</summary>
        public IReadOnlyList<RootRotation> RotationChain { get { lock (_state) return _chain.Select(l => l.Rotation).ToList(); } }

        /// <summary>
        /// The accepted rotations, oldest first, each with its era registry (the one current when it was accepted; for a takeover
        /// the registry that authorised it). The handshake sends these so a peer pinned to an older root can follow.
        /// </summary>
        public IReadOnlyList<(RootRotation Rotation, SwarmRegistry? Era)> RotationLinks { get { lock (_state) return _chain.Select(l => (l.Rotation, l.Era)).ToList(); } }

        /// <summary>The accepted rotations with their era registries and what proves those.</summary>
        internal IReadOnlyList<ChainLink> Links { get { lock (_state) return _chain.ToList(); } }

        /// <summary>
        /// The registries that prove <see cref="Current"/> to a device that does not know its signer yet, oldest first, without
        /// <see cref="Current"/> itself. Empty when the pinned root signed <see cref="Current"/>. When a co-owner signed it, a device
        /// that has only the pinned root (one being paired), or that was away when that co-owner was added, needs these first: pass
        /// them with the registry to <see cref="AcceptAsync(byte[], IReadOnlyList{byte[]})"/>. Pairing, the handshake and registry
        /// pushes send them.
        /// </summary>
        public IReadOnlyList<SwarmRegistry> CurrentProof { get { var path = ProofPath; return path.Take(path.Count - 1).ToList(); } }

        /// <summary><see cref="CurrentProof"/> followed by <see cref="Current"/>, as one snapshot. Empty without a current registry.</summary>
        internal IReadOnlyList<SwarmRegistry> ProofPath { get { lock (_state) return _proof.Path; } }

        /// <summary><see cref="ProofPath"/> and <see cref="History"/> of the same moment.</summary>
        internal (IReadOnlyList<SwarmRegistry> Path, IReadOnlyList<RegistryRef> History) CurrentWithHistory { get { lock (_state) return (_proof.Path, _history.ToList()); } }

        /// <summary>The registries <see cref="Current"/> follows from as far as this device knows, oldest first, ending in <see cref="Current"/>.</summary>
        internal IReadOnlyList<RegistryRef> History { get { lock (_state) return _history.ToList(); } }

        /// <summary>
        /// True when the owner <paramref name="ownerPublicKey"/> can bring in a new device: the current registry lets it sign, and what
        /// it signs can be proven from the pinned root alone, which is all a new device has (from the invite). False for a co-owner
        /// right after a root rotation, until the new root has signed a registry.
        /// </summary>
        public bool CanIntroduceDevices(byte[] ownerPublicKey)
        {
            lock (_state)
            {
                if (Current == null || !_proof.Since.TryGetValue(Convert.ToHexString(ownerPublicKey), out var since)) return false;
                return since < 0 || _proof.Path[0].Signer.AsSpan().SequenceEqual(PinnedRoot);
            }
        }

        /// <summary>Why <see cref="CanIntroduceDevices"/> says no, for the person and for a log; null when it says yes.</summary>
        internal string? WhyNotIntroduce(byte[] ownerPublicKey)
        {
            lock (_state)
            {
                if (CanIntroduceDevices(ownerPublicKey)) return null;
                if (Current is not { } now) return "This device cannot let a new one in: it has no verified registry.";
                var number = $"the hive's current registry (number {now.Seq})";
                if (now.IsRevoked(ownerPublicKey)) return $"This device cannot let a new one in: its key is revoked in {number}.";
                if (!now.IsActiveOwner(ownerPublicKey)) return $"This device cannot let a new one in: it is not an owner in {number}.";
                if (IsSuperseded(ownerPublicKey)) return $"This device cannot let a new one in now: its key was the hive's root before another owner took over, and the new root has not listed it as an owner in {number}.";
                return "This device cannot let a new one in now: a new device could not check what it signs. The hive's root has changed, or many owners in a row were made by other owners, and the root has not signed a registry since.";
            }
        }

        /// <summary>The rotations an owner refused when resolving conflicts on this device (refused again whenever re-delivered).</summary>
        public IReadOnlyList<RootRotation> RefusedRotations { get { lock (_state) return _refused.ToList(); } }

        /// <summary>The unresolved rotation conflict, or null.</summary>
        public RotationConflict? Conflict { get; private set; }

        /// <summary>True while a rotation conflict is unresolved: no registry or rotation is accepted.</summary>
        public bool IsConflicted => Conflict != null;

        /// <summary>Creates a verifier for a device that pinned <paramref name="pinnedRoot"/> at pairing.</summary>
        public RegistryVerifier(IPortableCrypto crypto, byte[] hiveId, byte[] pinnedRoot)
        {
            _crypto = crypto;
            HiveId = (byte[])hiveId.Clone();
            PinnedRoot = (byte[])pinnedRoot.Clone();
            _proof = RootOnly(PinnedRoot);
        }

        private static ProofState RootOnly(byte[] root) => new(Array.Empty<SwarmRegistry>(), new Dictionary<string, int> { [Convert.ToHexString(root)] = -1 });

        // The keys that may sign the next registry while `registry` is the current one (rule 3).
        private HashSet<string> SignersUnder(SwarmRegistry registry)
        {
            var keys = registry.Owners.Select(o => o.OwnerPublicKey).Where(registry.IsActiveOwner).ToList();
            if (!registry.IsRevoked(PinnedRoot)) keys.Add(PinnedRoot);
            return keys.Where(k => !IsSuperseded(k)).Select(Convert.ToHexString).ToHashSet();
        }

        // The proof after `prior`'s last registry is followed by `accepted`. `signers`: who may sign after it.
        private static ProofState Extend(ProofState prior, SwarmRegistry accepted, HashSet<string> signers)
        {
            var from = prior.Since.GetValueOrDefault(Convert.ToHexString(accepted.Signer), -1);
            var path = prior.Path.Take(from + 1).Append(accepted).ToList();
            var at = from + 1;
            var since = signers.ToDictionary(k => k, k => prior.Since.TryGetValue(k, out var i) ? Math.Min(i, at) : at);
            var over = path.Count - (MaxProofLength + 1);
            if (over > 0)
            {
                // Bounded: more than MaxProofLength owners made by owners in a row. Members that are not that far behind are still
                // served; a new device is not, until the root signs (CanIntroduceDevices says so).
                path.RemoveRange(0, over);
                since = since.ToDictionary(kv => kv.Key, kv => kv.Value < 0 ? -1 : Math.Max(0, kv.Value - over));
            }
            return new ProofState(path, since);
        }

        // The pin moved: the proof starts again at the current registry, which every device that follows the rotation gets with it.
        private void RebaseProof()
        {
            var since = Current == null ? new Dictionary<string, int>() : SignersUnder(Current).ToDictionary(k => k, _ => 0);
            if (Current == null || !Current.IsRevoked(PinnedRoot)) since[Convert.ToHexString(PinnedRoot)] = -1;
            _proof = new ProofState(Current == null ? Array.Empty<SwarmRegistry>() : new[] { Current }, since);
        }

        /// <summary>
        /// Raised after a registry is adopted as <see cref="Current"/> (newer than the one before, or the one that stands of two with the same
        /// number: see <see cref="RegistryForked"/>), whichever path delivered it: a handshake, pairing, relayed sync or the app. Lets an app keep the newest registry for its next start (a member that only
        /// kept registries handed to it directly restarted with an older one; Lore, 2026-12-01). Raised synchronously on the accepting
        /// path: handlers must return quickly and not throw (an exception is swallowed so it never fails that path).
        /// </summary>
        public event Action<SwarmRegistry>? Accepted;

        /// <summary>
        /// Raised when this device learns that two owners changed the hive while apart and that one change was dropped: once for each
        /// registry dropped (not for one whose signer the kept registry removes, on a device that had the kept one first). That can be later than
        /// <see cref="Accepted"/>, also after a restart: a device that was let in meanwhile hands on the newest registry and cannot say what
        /// it follows, so this device learns it from the next one that can. When
        /// <see cref="RegistryFork.WasCurrent"/> is true, what this device's owner signed above <see cref="RegistryFork.LastCommonSeq"/> is no longer in
        /// force: its app makes those changes again, or asks its person. Of two registries with the same number every device keeps the same one: the one that takes
        /// away the other's signer; else the pinned root's; else the one whose signer's key comes first. A registry with a higher number
        /// stands against one with a lower. Same rules as <see cref="Accepted"/>, and raised after it.
        /// </summary>
        public event Action<RegistryFork>? RegistryForked;

        /// <summary>
        /// Raised when this device learned from another what lies before its current registry, which did not change. <see cref="Transport.SwarmRegistrySync"/>
        /// passes it on: a device that talks only to this one may be waiting for it.
        /// </summary>
        internal event Action? HistoryLearned;

        /// <summary>Raised after a rotation re-pins the root. Same rules as <see cref="Accepted"/>.</summary>
        public event Action<RootRotation>? RootRotated;

        /// <summary>Raised when a fork is detected (<see cref="RegistryDecision.Conflict"/>). Same rules as <see cref="Accepted"/>.</summary>
        public event Action<RotationConflict>? RotationConflicted;

        /// <summary>Raised when <see cref="ResolveConflictAsync"/> settles a conflict: the conflict and the chosen rotation.</summary>
        public event Action<RotationConflict, RootRotation>? ConflictResolved;

        /// <summary>
        /// Raised after any change to the trust state (<see cref="ExportTrustState"/>): a registry, a rotation, a conflict or its
        /// resolution. Keep the exported state for the next start. Same rules as <see cref="Accepted"/>.
        /// </summary>
        public event Action? TrustStateChanged;

        private static void Raise<T>(Action<T>? handlers, T arg)
        {
            if (handlers == null) return;
            foreach (Action<T> h in handlers.GetInvocationList()) { try { h(arg); } catch { } } // a listener never fails the accepting path
        }

        private void RaiseChanged() => Raise(TrustStateChanged);

        private static void Raise(Action? handlers)
        {
            if (handlers == null) return;
            foreach (Action h in handlers.GetInvocationList()) { try { h(); } catch { } }
        }

        /// <summary>
        /// Checks a registry against every rule and adopts it as <see cref="Current"/> only when all pass. This is the call for a registry that
        /// was signed on this device: one with the next number is taken to follow the current one.
        /// </summary>
        public Task<RegistryDecision> AcceptAsync(byte[] registryWire) => AcceptAsync(registryWire, Array.Empty<byte[]>(), null, signedHere: true);

        /// <summary>
        /// As <see cref="AcceptAsync(byte[])"/>, for a registry that comes with its <paramref name="proof"/> (the sender's
        /// <see cref="CurrentProof"/>). When this device does not know the signer as an owner, the proof's registries are taken in
        /// order first, each under the same rules as any registry, so nothing is accepted that would not have been if this device had
        /// been there when it was signed. <see cref="Accepted"/> is raised once, for the newest one adopted. The answer is about
        /// <paramref name="registryWire"/>; registries of the proof that were adopted stay adopted when it is refused.
        /// </summary>
        public Task<RegistryDecision> AcceptAsync(byte[] registryWire, IReadOnlyList<byte[]> proof) => AcceptAsync(registryWire, proof, null);

        /// <summary>As the public overload, with the sender's <see cref="History"/> (null: it sent none).</summary>
        internal async Task<RegistryDecision> AcceptAsync(byte[] registryWire, IReadOnlyList<byte[]> proof, IReadOnlyList<RegistryRef>? history, bool signedHere = false)
        {
            if (proof.Count > MaxProofLength) return RegistryDecision.Malformed;
            SwarmRegistry candidate;
            List<SwarmRegistry> steps;
            try { candidate = SwarmRegistry.FromWire(registryWire); steps = proof.Select(SwarmRegistry.FromWire).ToList(); }
            catch (CanonicalFormatException) { return RegistryDecision.Malformed; }

            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                // Of the sender's history only what leads to this registry counts.
                if (history != null && (history.Count == 0 || !history[^1].Is(RegistryRef.Of(candidate)))) history = null;
                var (before, mine) = (Current, History);
                var follows = before != null && (signedHere && candidate.Seq == before.Seq + 1 || SignersUnder(before).All(k => k == Convert.ToHexString(candidate.Signer)));
                var decision = await EvaluateAsync(candidate).ConfigureAwait(false);
                if (steps.Count > 0 && decision is RegistryDecision.SignerNotAuthorized or RegistryDecision.SignerRevoked)
                {
                    foreach (var step in steps)
                    {
                        // One this device cannot use (it is past it already, say) is skipped: only the registry itself counts in the end.
                        decision = await EvaluateAsync(step).ConfigureAwait(false);
                        if (decision == RegistryDecision.Accepted) Adopt(step, UpTo(history, step), follows: false);
                        else if (decision == RegistryDecision.BadSignature) break;
                    }
                    if (decision != RegistryDecision.BadSignature) decision = await EvaluateAsync(candidate).ConfigureAwait(false);
                }
                if (decision == RegistryDecision.Accepted) Adopt(candidate, history, follows);
                var forks = new List<RegistryFork>();
                if (decision == RegistryDecision.NotNewer && await IsNewRivalAsync(candidate).ConfigureAwait(false)) forks.Add(new RegistryFork(candidate, Current!, LastCommonSeq(mine, history), WasCurrent: false));
                var changed = !ReferenceEquals(Current, before);
                if (changed && before != null && Judge(before, mine, history, follows) is { } dropped) forks.Add(dropped);
                // A history says something only with a registry that was taken here: with a refused one it is anybody's word.
                var (late, settled, learned) = history == null || decision is not (RegistryDecision.Accepted or RegistryDecision.NotNewer) ? (Array.Empty<RegistryFork>(), false, false) : Settle(history);
                forks.AddRange(late);
                if (Current is { } current && changed)
                {
                    Raise(Accepted, current);
                    RaiseChanged();
                    // A held takeover may be authorised now.
                    // Known owners first. Two held takeovers that both become valid are two owners taking over at once: the
                    // first is accepted and the second raises the conflict, as it would arriving any other way.
                    foreach (var held in _pending.Values.SelectMany(l => l).OrderBy(h => current.IsActiveOwner(h.EffectiveSigner) ? 0 : 1).ToList())
                        await AcceptRotationCoreAsync(held, null, Array.Empty<SwarmRegistry>()).ConfigureAwait(false);
                }
                else if (settled) RaiseChanged();
                if (learned && !changed) Raise(HistoryLearned);
                foreach (var fork in forks) Raise(RegistryForked, fork);
                return decision;
            }
            finally { _gate.Release(); }
        }

        /// <summary>
        /// Takes in what a peer said its registry follows (<see cref="History"/>), when that is on the line of <see cref="Current"/>: the peer may
        /// remember more than the device <see cref="Current"/> came from. A history is only a member's word: call it for authenticated peers.
        /// </summary>
        internal async Task LearnHistoryAsync(IReadOnlyList<RegistryRef> theirs)
        {
            if (!CanLearnFrom(theirs)) return;
            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                var (forks, settled, learned) = Settle(theirs);
                if (settled) RaiseChanged();
                if (learned) Raise(HistoryLearned);
                foreach (var fork in forks) Raise(RegistryForked, fork);
            }
            finally { _gate.Release(); }
        }

        /// <summary>Whether <see cref="LearnHistoryAsync"/> could change anything. Cheap.</summary>
        internal bool CanLearnFrom(IReadOnlyList<RegistryRef> theirs)
        {
            lock (_state)
            {
                var line = OnMyLine(theirs);
                return line.Count > 0 && (line[0].Seq < _history[0].Seq && _history.Count < MaxHistory || _unsettled.Any(u => u.Registry.Seq >= line[0].Seq || theirs.Count >= MaxHistory));
            }
        }

        /// <summary>How much this device knows of its line: changes whenever <see cref="LearnHistoryAsync"/> changed something.</summary>
        internal (int Known, int Unsettled) HistoryState { get { lock (_state) return (_history.Count, _unsettled.Count); } }

        // The part of a history that Current follows from: up to the last registry that is known here to be on Current's line.
        private List<RegistryRef> OnMyLine(IReadOnlyList<RegistryRef> theirs)
        {
            var last = theirs.Count - 1;
            while (last >= 0 && !_history.Any(theirs[last].Is)) last--;
            return theirs.Take(last + 1).ToList();
        }

        private static IReadOnlyList<RegistryRef>? UpTo(IReadOnlyList<RegistryRef>? history, SwarmRegistry registry)
        {
            var part = history?.Where(h => h.Seq <= registry.Seq).ToList();
            return part is { Count: > 0 } && part[^1].Is(RegistryRef.Of(registry)) ? part : null;
        }

        // Current has just taken the place of `before`. The fork, when it is known that it does not follow it; kept as unsettled when nobody said.
        private RegistryFork? Judge(SwarmRegistry before, IReadOnlyList<RegistryRef> mine, IReadOnlyList<RegistryRef>? history, bool follows)
        {
            lock (_state)
            {
                var now = Current!;
                var was = RegistryRef.Of(before);
                var line = history == null ? null : OnMyLine(history);
                if (now.Seq == was.Seq || line != null && line.Any(h => h.Seq == was.Seq && !h.Is(was))) return new RegistryFork(before, now, LastCommonSeq(mine, line), WasCurrent: true);
                if (follows) return null;
                var confirmed = line != null && line.Any(was.Is);
                if (confirmed && !Undoes(now, before) || _unsettled.Any(u => RegistryRef.Of(u.Registry).Is(was))) return null;
                _unsettled.Add(new Unsettled(before, mine, confirmed));
                if (_unsettled.Count > MaxUnsettled) _unsettled.RemoveAt(0);
                return null;
            }
        }

        // Judges what is unsettled by another device's history, and learns from it what lies before what is known here.
        private (IReadOnlyList<RegistryFork> Forks, bool Settled, bool Learned) Settle(IReadOnlyList<RegistryRef> theirs)
        {
            var forks = new List<RegistryFork>();
            lock (_state)
            {
                var line = OnMyLine(theirs);
                if (line.Count == 0) return (forks, false, false);
                var settled = false;
                foreach (var u in _unsettled.ToList())
                {
                    var was = RegistryRef.Of(u.Registry);
                    var dropped = line.Any(h => h.Seq == was.Seq && !h.Is(was));
                    var confirmed = line.Any(was.Is);
                    // No device remembers more than MaxHistory: from here on nobody can tell. What is gone is told, what is not needs no telling.
                    var forgotten = !dropped && !confirmed && theirs.Count >= MaxHistory && line[0].Seq > was.Seq;
                    if (!dropped && !confirmed && !forgotten) continue;
                    var undone = Undoes(Current!, u.Registry);
                    if (confirmed && undone && u.Confirmed) continue;
                    settled = true;
                    if (confirmed && undone) { _unsettled[_unsettled.IndexOf(u)] = u with { Confirmed = true }; continue; }
                    _unsettled.Remove(u);
                    if (dropped || forgotten && undone && !u.Confirmed) forks.Add(new RegistryFork(u.Registry, Current!, dropped ? LastCommonSeq(u.History, line) : null, WasCurrent: true));
                }
                var older = line.Where(h => h.Seq < _history[0].Seq).ToList();
                var agree = line.All(h => _history.All(m => m.Seq != h.Seq || m.Is(h)));
                var learned = older.Count > 0 && agree && _history.Count < MaxHistory;
                if (learned) _history = older.Concat(_history).TakeLast(MaxHistory).ToList();
                return (forks, settled || learned, learned);
            }
        }

        // Something `before` says is not so in `now`: a key it revoked is not revoked, or one it lists is neither listed nor revoked.
        private static bool Undoes(SwarmRegistry now, SwarmRegistry before)
        {
            var revoked = now.Revocations.Select(r => Convert.ToHexString(r.PublicKey)).ToHashSet();
            var listed = now.Members.Select(m => m.DevicePublicKey).Concat(now.Owners.Select(o => o.OwnerPublicKey)).Select(Convert.ToHexString).ToHashSet();
            return before.Revocations.Any(r => !revoked.Contains(Convert.ToHexString(r.PublicKey)))
                || before.Members.Select(m => m.DevicePublicKey).Concat(before.Owners.Select(o => o.OwnerPublicKey)).Select(Convert.ToHexString).Any(k => !listed.Contains(k) && !revoked.Contains(k));
        }

        // Where two lines parted: the highest number whose registry is in both, if the next one is known in both too. Without that check a hole in
        // what one side remembers would look like an earlier parting.
        private static ulong? LastCommonSeq(IReadOnlyList<RegistryRef> mine, IReadOnlyList<RegistryRef>? theirs)
        {
            if (theirs == null) return null;
            var last = mine.Where(m => theirs.Any(m.Is)).Select(m => (ulong?)m.Seq).Max();
            return last != null && mine.Any(m => m.Seq == last + 1) && theirs.Any(t => t.Seq == last + 1) ? last : null;
        }

        // A genuine registry with Current's number that lost against it and was not seen before (remembered from here on).
        private async Task<bool> IsNewRivalAsync(SwarmRegistry candidate)
        {
            if (Current == null || candidate.Seq != Current.Seq || !SignersUnder(Current).Contains(Convert.ToHexString(candidate.Signer))) return false;
            var id = RegistryRef.Of(candidate);
            if (id.Is(RegistryRef.Of(Current)) || _rivals.Count >= MaxRivals || _rivals.Any(r => r.AsSpan().SequenceEqual(id.Id))) return false;
            if (!await SwarmKey.VerifyAsync(_crypto, candidate.Signer, candidate.ToSignedBytes(), candidate.Signature).ConfigureAwait(false)) return false;
            _rivals.Add(id.Id);
            return true;
        }

        // Of two registries with the same number, whether `candidate` stands. Every device must answer alike whichever it saw first, so this
        // looks at nothing but the two and the pin. Taking an owner's rights away beats what that owner signed meanwhile: a lost device
        // cannot undo its own removal by signing the same number. When each removes the other's signer neither side yields; the root settles it.
        private bool Replaces(SwarmRegistry candidate, SwarmRegistry current)
        {
            if (!SignersUnder(current).Contains(Convert.ToHexString(candidate.Signer))) return false;
            var id = RegistryRef.Of(candidate);
            if (_rivals.Any(r => r.AsSpan().SequenceEqual(id.Id))) return false; // left for another before: never back and forth
            if (!SignersUnder(candidate).Contains(Convert.ToHexString(current.Signer))) return true;
            var byRoot = candidate.Signer.AsSpan().SequenceEqual(PinnedRoot);
            if (byRoot != current.Signer.AsSpan().SequenceEqual(PinnedRoot)) return byRoot;
            var order = candidate.Signer.AsSpan().SequenceCompareTo(current.Signer);
            return (order != 0 ? order : id.Id.AsSpan().SequenceCompareTo(RegistryRef.Of(current).Id)) < 0;
        }

        // Makes an evaluated (Accepted) registry the current one. Raises nothing. `follows`: it is known to follow Current without a history.
        private void Adopt(SwarmRegistry registry, IReadOnlyList<RegistryRef>? history = null, bool follows = false)
        {
            lock (_state)
            {
                if (Current == null || registry.Seq > Current.Seq) _rivals.Clear();
                else if (_rivals.Count < MaxRivals) _rivals.Add(RegistryRef.Of(Current).Id);
                // What lies before is what the sender says, and what this device knows of the same line: its own history counts only when the
                // two have a registry in common, or Current's dropped line would be handed on as if this registry followed it (Worf).
                var known = history != null ? history.Take(history.Count - 1)
                    : follows && registry.Seq > Current!.Seq ? _history : Enumerable.Empty<RegistryRef>();
                if (history != null && history.Any(h => _history.Any(h.Is))) known = _history.Where(h => h.Seq < history[0].Seq).Concat(known);
                _history = known.Append(RegistryRef.Of(registry)).TakeLast(MaxHistory).ToList();
                Current = registry;
                if (registry.Signer.AsSpan().SequenceEqual(PinnedRoot))
                {
                    _anchor = registry;
                    // The new root may list a superseded root as an owner again on purpose.
                    _superseded.RemoveAll(k => registry.IsActiveOwner(k));
                }
                _proof = Extend(_proof, registry, SignersUnder(registry));
            }
        }

        private async Task<RegistryDecision> EvaluateAndAdoptAsync(SwarmRegistry candidate)
        {
            var decision = await EvaluateAsync(candidate).ConfigureAwait(false);
            if (decision == RegistryDecision.Accepted) Adopt(candidate);
            return decision;
        }

        private async Task<RegistryDecision> EvaluateAsync(SwarmRegistry candidate)
        {
            // 1. Same hive.
            if (!candidate.HiveId.AsSpan().SequenceEqual(HiveId)) return RegistryDecision.WrongHive;

            // While a fork is unresolved, nothing is trusted to move forward.
            if (IsConflicted) return RegistryDecision.Conflicted;

            // 2. Strictly newer than the current verified registry, or the one that stands of two with its number. The first one must
            //    have seq >= 1.
            if (Current != null ? candidate.Seq < Current.Seq || candidate.Seq == Current.Seq && !Replaces(candidate, Current) : candidate.Seq == 0)
                return RegistryDecision.NotNewer;

            // 3. The signer is the pinned root, or an owner listed in the CURRENT verified registry, and in either case not
            //    revoked in it, nor a root superseded by a takeover. Without a current registry only the pinned root qualifies.
            var signerIsRoot = candidate.Signer.AsSpan().SequenceEqual(PinnedRoot);
            if (Current != null && Current.IsRevoked(candidate.Signer)) return RegistryDecision.SignerRevoked;
            if (IsSuperseded(candidate.Signer)) return RegistryDecision.SignerRevoked;
            var signerIsCurrentOwner = Current != null && Current.IsActiveOwner(candidate.Signer);
            if (!signerIsRoot && !signerIsCurrentOwner) return RegistryDecision.SignerNotAuthorized;

            // 4. The signature verifies over the bytes WE re-encode, never over bytes taken from the wire.
            if (!await SwarmKey.VerifyAsync(_crypto, candidate.Signer, candidate.ToSignedBytes(), candidate.Signature).ConfigureAwait(false))
                return RegistryDecision.BadSignature;

            // 5. At least one owner remains.
            if (candidate.Owners.Count(o => !candidate.IsRevoked(o.OwnerPublicKey)) == 0) return RegistryDecision.NoOwners;

            return RegistryDecision.Accepted;
        }

        private bool IsSuperseded(byte[] key) => _superseded.Any(k => k.AsSpan().SequenceEqual(key));

        /// <summary>
        /// Re-pins the root. Accepted when, for this hive, with a sequence greater than the last rotation and naming the pinned
        /// root as the old root, it is either:
        /// a root rotation, signed by the pinned root (not revoked in the current registry); or
        /// a takeover, signed by its NEW root, an active owner in the current registry (not revoked, not superseded), bound to a
        /// registry seq this device has (else <see cref="RegistryDecision.NeedRegistry"/> and it is held).
        /// The new root must not be revoked. A different valid rotation out of a root this device already rotated away from is
        /// a fork: <see cref="RegistryDecision.Conflict"/>. After a takeover the old root is treated as revoked.
        /// </summary>
        /// <param name="rotationWire">The rotation.</param>
        /// <param name="eraRegistryWire">
        /// Optionally, the registry that authorised it (what the sender held when it accepted it; the handshake supplies it). Needed
        /// to judge a RIVAL takeover bound to a registry newer than this device's era for that root, so the fork is still detected.
        /// </param>
        public Task<RegistryDecision> AcceptRootRotationAsync(byte[] rotationWire, byte[]? eraRegistryWire = null) =>
            AcceptRootRotationAsync(rotationWire, eraRegistryWire, Array.Empty<byte[]>());

        /// <summary>
        /// As <see cref="AcceptRootRotationAsync(byte[], byte[])"/>, with the registries that prove <paramref name="eraRegistryWire"/>
        /// (the sender's <see cref="CurrentProof"/> when it accepted the rotation): a rival's authorising registry may be signed by a
        /// co-owner this device never saw being added.
        /// </summary>
        public async Task<RegistryDecision> AcceptRootRotationAsync(byte[] rotationWire, byte[]? eraRegistryWire, IReadOnlyList<byte[]> eraProof)
        {
            if (eraProof.Count > MaxProofLength) return RegistryDecision.Malformed;
            RootRotation rotation;
            SwarmRegistry? era = null;
            List<SwarmRegistry> proof;
            try
            {
                rotation = RootRotation.FromWire(rotationWire);
                if (eraRegistryWire is { Length: > 0 }) era = SwarmRegistry.FromWire(eraRegistryWire);
                proof = eraProof.Select(SwarmRegistry.FromWire).ToList();
            }
            catch (CanonicalFormatException) { return RegistryDecision.Malformed; }
            await _gate.WaitAsync().ConfigureAwait(false);
            try { return await AcceptRotationCoreAsync(rotation, era, proof).ConfigureAwait(false); }
            finally { _gate.Release(); }
        }

        private async Task<RegistryDecision> AcceptRotationCoreAsync(RootRotation rotation, SwarmRegistry? suppliedEra, IReadOnlyList<SwarmRegistry> suppliedProof)
        {
            if (!rotation.HiveId.AsSpan().SequenceEqual(HiveId)) return RegistryDecision.WrongHive;

            // Fork check FIRST (Data): a rotation out of ANY root already rotated away from. After a takeover the pin has moved,
            // so the plain rule below would refuse a rival as SignerNotAuthorized and nobody would notice the fork.
            var link = _chain.FirstOrDefault(l => l.Rotation.OldRoot.AsSpan().SequenceEqual(rotation.OldRoot));
            if (link != null)
            {
                if (link.Rotation.SameAs(rotation)) return RegistryDecision.NotNewer;
                // An owner already settled a conflict out of this root: anything else from it is refused, never a new freeze (Data).
                if (_resolvedRoots.Any(k => k.AsSpan().SequenceEqual(rotation.OldRoot))) return RegistryDecision.Refused;
                // Judge the rival as of that root's era, in a scratch context: pin = the old root (NOT superseded there), current =
                // the link's era. A rival takeover bound to a NEWER registry than that era is judged against the registry it
                // supplies, when that registry is a valid successor of the era (signed by the old root, or by an owner active in the
                // era). Otherwise two takeovers citing different registries would split the hive silently (Data).
                var rivalEra = link.Era;
                if (rotation.IsTakeover && suppliedEra != null && (rivalEra == null || suppliedEra.Seq > rivalEra.Seq))
                {
                    // Its signer may be an owner made after that era: follow the supplied proof from the era to it, by the same rule.
                    var prior = rivalEra;
                    foreach (var step in suppliedProof)
                        if (step.Seq < suppliedEra.Seq && await IsValidSuccessorAsync(step, link.Rotation.OldRoot, prior).ConfigureAwait(false)) prior = step;
                    if (await IsValidSuccessorAsync(suppliedEra, link.Rotation.OldRoot, prior).ConfigureAwait(false)) rivalEra = suppliedEra;
                }
                // Only a rival valid in that root's era raises a conflict; junk would otherwise freeze a hive for free (Data).
                var validity = await ValidateAsync(rotation, rivalEra, rivalCheck: true).ConfigureAwait(false);
                if (validity != RegistryDecision.Accepted) return validity;
                if (Conflict == null)
                {
                    lock (_state) Conflict = new RotationConflict(link.Rotation, rotation);
                    Raise(RotationConflicted, Conflict);
                    RaiseChanged();
                }
                return RegistryDecision.Conflict;
            }

            if (IsConflicted) return RegistryDecision.Conflicted;
            if (!rotation.OldRoot.AsSpan().SequenceEqual(PinnedRoot)) return RegistryDecision.SignerNotAuthorized;
            if (rotation.Seq <= RootRotationSeq) return RegistryDecision.NotNewer;
            if (IsSuperseded(rotation.EffectiveSigner)) return RegistryDecision.SignerRevoked;
            if (rotation.IsTakeover && (Current == null || Current.Seq < rotation.AuthRegistrySeq))
            {
                // Hold it only if it is a well-formed, correctly signed self-promotion, and never let one displace another signer's.
                if (!rotation.EffectiveSigner.AsSpan().SequenceEqual(rotation.NewRoot)) return RegistryDecision.SignerNotAuthorized;
                if (!await SwarmKey.VerifyAsync(_crypto, rotation.EffectiveSigner, rotation.ToSignedBytes(), rotation.Signature).ConfigureAwait(false))
                    return RegistryDecision.BadSignature;
                var key = Convert.ToHexString(rotation.OldRoot);
                if (!_pending.TryGetValue(key, out var held)) _pending[key] = held = new List<RootRotation>();
                var same = held.FindIndex(h => h.EffectiveSigner.AsSpan().SequenceEqual(rotation.EffectiveSigner));
                if (same >= 0) held[same] = rotation;          // a signer's newer takeover replaces its own
                else if (held.Count < MaxPendingPerRoot) held.Add(rotation);
                else if (Current != null && Current.IsActiveOwner(rotation.EffectiveSigner))
                {
                    // Full: an owner this device already knows takes the place of a signer it does not, so strangers' self-signed
                    // takeovers cannot fill the set and lock a real co-owner out.
                    var stranger = held.FindIndex(h => !Current.IsActiveOwner(h.EffectiveSigner));
                    if (stranger >= 0) held[stranger] = rotation;
                }
                return RegistryDecision.NeedRegistry;
            }
            var decision = await ValidateAsync(rotation, Current, rivalCheck: false).ConfigureAwait(false);
            if (decision != RegistryDecision.Accepted) return decision;

            lock (_state)
            {
                _chain.Add(new ChainLink(rotation, Current, CurrentProof));
                if (rotation.IsTakeover) _superseded.Add((byte[])rotation.OldRoot.Clone());
                PinnedRoot = (byte[])rotation.NewRoot.Clone();
                RootRotationSeq = rotation.Seq;
                _anchor = null; // nothing is signed by the new root yet
                RebaseProof();
            }
            _pending.Clear(); // the pin moved: nothing held for an older root applies any more
            Raise(RootRotated, rotation);
            RaiseChanged();
            return RegistryDecision.Accepted;
        }

        /// <summary>
        /// True when <paramref name="candidate"/> could have followed <paramref name="prior"/> while <paramref name="root"/> was the
        /// pinned root: same hive, newer, signed by that root or by an owner active (not revoked) in <paramref name="prior"/>, and
        /// its signature verifies. Used only to judge a rival rotation's authorising registry; it never changes this device's state.
        /// </summary>
        private async Task<bool> IsValidSuccessorAsync(SwarmRegistry candidate, byte[] root, SwarmRegistry? prior)
        {
            if (!candidate.HiveId.AsSpan().SequenceEqual(HiveId)) return false;
            if (prior != null && candidate.Seq <= prior.Seq) return false;
            var byRoot = candidate.Signer.AsSpan().SequenceEqual(root);
            if (prior != null && prior.IsRevoked(candidate.Signer)) return false;
            if (!byRoot && !(prior != null && prior.IsActiveOwner(candidate.Signer))) return false;
            return await SwarmKey.VerifyAsync(_crypto, candidate.Signer, candidate.ToSignedBytes(), candidate.Signature).ConfigureAwait(false);
        }

        /// <summary>
        /// For a device pinned AFTER one or more rotations (paired from an invite that pinned the root at the time, so it has no chain
        /// of its own): records the leading part of a peer's chain that leads TO this device's pin as history, and returns how many
        /// links that was (the caller applies the rest as usual). Without this, such a device judged the first link (out of a root
        /// it never pinned) as a rotation of its own, refused it, and failed every handshake with a member that had the chain
        /// (Lore, 2026-12-01). The history is checked: every link's signature verifies, the links join up (each old root is the
        /// previous new root), and it ends at the pin. Taking it in also lets this device refuse superseded roots and see forks.
        /// Does nothing (returns 0) when this device already has a chain, or the chain does not pass through its pin.
        /// </summary>
        public Task<int> AcceptHistoryAsync(IReadOnlyList<(byte[] Rotation, byte[] Era)> links) =>
            AcceptHistoryAsync(links.Select(l => new RotationLinkWire(l.Rotation, l.Era, Array.Empty<byte[]>())).ToList());

        /// <summary>As the public overload, for links that carry their era registry's proof (kept, to pass on with the chain).</summary>
        internal async Task<int> AcceptHistoryAsync(IReadOnlyList<RotationLinkWire> links)
        {
            if (links.Count == 0) return 0;
            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                if (_chain.Count > 0) return 0;
                var parsed = new List<ChainLink>();
                foreach (var l in links)
                {
                    try { parsed.Add(new ChainLink(RootRotation.FromWire(l.Rotation), l.Era.Length == 0 ? null : SwarmRegistry.FromWire(l.Era), l.EraProof.Select(SwarmRegistry.FromWire).ToList())); }
                    catch (CanonicalFormatException) { return 0; }
                }
                var end = parsed.FindLastIndex(l => l.Rotation.NewRoot.AsSpan().SequenceEqual(PinnedRoot));
                if (end < 0) return 0;
                for (int i = 0; i <= end; i++)
                {
                    var rotation = parsed[i].Rotation;
                    if (!rotation.HiveId.AsSpan().SequenceEqual(HiveId)) return 0;
                    if (i > 0 && !rotation.OldRoot.AsSpan().SequenceEqual(parsed[i - 1].Rotation.NewRoot)) return 0;
                    if (!await SwarmKey.VerifyAsync(_crypto, rotation.EffectiveSigner, rotation.ToSignedBytes(), rotation.Signature).ConfigureAwait(false)) return 0;
                }
                lock (_state)
                {
                    for (int i = 0; i <= end; i++)
                    {
                        _chain.Add(parsed[i]);
                        if (parsed[i].Rotation.IsTakeover) _superseded.Add((byte[])parsed[i].Rotation.OldRoot.Clone());
                    }
                    RootRotationSeq = Math.Max(RootRotationSeq, parsed[end].Rotation.Seq);
                    // The pinned root's own registry may list a superseded root as an owner again on purpose (as in Adopt). That is the
                    // last one IT signed: the current one may be a co-owner's.
                    if (_anchor is { } anchor) _superseded.RemoveAll(anchor.IsActiveOwner);
                    _proof = _proof with { Since = _proof.Since.Where(kv => !IsSuperseded(Convert.FromHexString(kv.Key))).ToDictionary(kv => kv.Key, kv => kv.Value) };
                }
                RaiseChanged();
                return end + 1;
            }
            finally { _gate.Release(); }
        }

        /// <summary>The signer and signature rules for a rotation, judged against <paramref name="era"/> (the registry current then).</summary>
        private async Task<RegistryDecision> ValidateAsync(RootRotation rotation, SwarmRegistry? era, bool rivalCheck)
        {
            var signer = rotation.EffectiveSigner;
            if (!rotation.IsTakeover)
            {
                // A root rotation: a root revoked in the current registry cannot rotate the pin (0.2.13, Data).
                if (era != null && era.IsRevoked(rotation.OldRoot)) return RegistryDecision.SignerRevoked;
            }
            else
            {
                // A takeover: a co-owner can only promote ITSELF, and must be an active owner in the registry that authorised it.
                if (!signer.AsSpan().SequenceEqual(rotation.NewRoot)) return RegistryDecision.SignerNotAuthorized;
                if (era == null || era.Seq < rotation.AuthRegistrySeq) return rivalCheck ? RegistryDecision.SignerNotAuthorized : RegistryDecision.NeedRegistry;
                if (era.IsRevoked(signer)) return RegistryDecision.SignerRevoked;
                if (!era.IsActiveOwner(signer)) return RegistryDecision.SignerNotAuthorized;
            }
            // The pin never moves to a revoked key (0.2.13, Data).
            if (era != null && era.IsRevoked(rotation.NewRoot)) return RegistryDecision.SignerRevoked;
            if (!await SwarmKey.VerifyAsync(_crypto, signer, rotation.ToSignedBytes(), rotation.Signature).ConfigureAwait(false))
                return RegistryDecision.BadSignature;
            return RegistryDecision.Accepted;
        }

        /// <summary>
        /// Settles the unresolved conflict in favour of <paramref name="chosen"/> (one of its two rotations). Call it ONLY after a
        /// person chose on THIS device, by matching <see cref="RootRotation.ComparisonCode"/> with the device that really took
        /// over. It affects this device's trust only. Choosing the rival re-pins to it and drops whatever this device accepted
        /// on the losing branch (its registry falls back to the one current before the fork). The loser is refused from then on.
        /// Throws when there is no conflict, when <paramref name="chosen"/> is neither contender, or when the two contenders'
        /// comparison codes are equal (then only a full-fingerprint compare or re-pairing can tell them apart; Data).
        /// </summary>
        public async Task ResolveConflictAsync(RootRotation chosen)
        {
            await _gate.WaitAsync().ConfigureAwait(false);
            RotationConflict conflict;
            RootRotation keep;
            try
            {
                conflict = Conflict ?? throw new InvalidOperationException("There is no rotation conflict to resolve.");
                if (conflict.Accepted.ComparisonCode == conflict.Rival.ComparisonCode)
                    throw new InvalidOperationException("The two contenders have the same comparison code; compare full key fingerprints or re-pair.");
                RootRotation drop;
                if (chosen.SameAs(conflict.Accepted)) { keep = conflict.Accepted; drop = conflict.Rival; }
                else if (chosen.SameAs(conflict.Rival)) { keep = conflict.Rival; drop = conflict.Accepted; }
                else throw new ArgumentException("The chosen rotation is not one of the two contenders.", nameof(chosen));

                lock (_state)
                {
                    if (ReferenceEquals(keep, conflict.Rival))
                    {
                        var index = _chain.FindIndex(l => l.Rotation.SameAs(conflict.Accepted));
                        var fork = _chain[index];
                        _chain.RemoveRange(index, _chain.Count - index);
                        _chain.Add(fork with { Rotation = keep });
                        Current = fork.Era;
                        _history = Current == null ? new() : new() { RegistryRef.Of(Current) };
                        _rivals.Clear();
                        _unsettled.Clear();
                        _anchor = null;
                        PinnedRoot = (byte[])keep.NewRoot.Clone();
                        RootRotationSeq = keep.Seq;
                        _superseded.Clear();
                        foreach (var l in _chain.Where(l => l.Rotation.IsTakeover)) _superseded.Add((byte[])l.Rotation.OldRoot.Clone());
                        RebaseProof();
                    }
                    _refused.Add(drop);
                    _resolvedRoots.Add((byte[])conflict.Accepted.OldRoot.Clone());
                    Conflict = null;
                }
                _pending.Clear();
            }
            finally { _gate.Release(); }
            if (ConflictResolved is { } handlers)
                foreach (Action<RotationConflict, RootRotation> h in handlers.GetInvocationList()) { try { h(conflict, keep); } catch { } }
            RaiseChanged();
        }

        // ------------------------------------------------------------------ trust state

        /// <summary>The leading format byte of <see cref="ExportTrustState"/>. A blob with an unknown value is refused, never misread.</summary>
        public const byte TrustStateFormat = 1;

        /// <summary>
        /// The leading format byte of a trust state that <see cref="TrustStateFormat"/> cannot hold: one of a hive with more than one owner
        /// (0.3.17), with what proves the current registry and which ones it follows. A hive with one owner keeps the format an older
        /// version still reads.
        /// </summary>
        public const byte TrustStateFormatWithProof = 2;

        /// <summary>
        /// The leading format byte of a trust state that <see cref="TrustStateFormatWithProof"/> cannot hold: one with a registry of which this
        /// device does not know yet whether it was dropped (see <see cref="RegistryForked"/>).
        /// </summary>
        public const byte TrustStateFormatUnsettled = 3;

        // Format 1 holds the pinned root's last registry and the current one: enough while nobody but the root can sign.
        private bool FitsFormat1() => _chain.All(l => l.EraProof.Count == 0) && _proof.Path.Count <= 1 && _proof.Since.Count <= 1
            && (Current == null || ReferenceEquals(Current, _anchor) || ReferenceEquals(Current, _chain.LastOrDefault()?.Era));

        /// <summary>
        /// Everything this device trusts, as one blob to keep next to the membership: the pin, the rotation chain with each
        /// rotation's era registry, the current registry and what proves it from the pinned root (<see cref="CurrentProof"/>),
        /// superseded roots, refused rotations, and an unresolved conflict (so a restart cannot forget it; Data). Restore with
        /// <see cref="RestoreAsync"/>. Keep it from the pairing on: the current registry alone cannot be verified after a restart
        /// when a co-owner signed it.
        /// </summary>
        public byte[] ExportTrustState()
        {
            lock (_state)
            {
                var format = _unsettled.Count > 0 ? TrustStateFormatUnsettled : FitsFormat1() ? TrustStateFormat : TrustStateFormatWithProof;
                var w = new CanonicalWriter().Tag(DomainTags.TrustState).Bytes(HiveId).Bytes(PinnedRoot).U64(RootRotationSeq);
                if (format == TrustStateFormat)
                    w.Bytes(Current?.ToWire() ?? Array.Empty<byte>())
                        .Bytes(_anchor?.ToWire() ?? Array.Empty<byte>())
                        .List(_chain, (x, l) => x.Bytes(l.Rotation.ToWire()).Bytes(l.Era?.ToWire() ?? Array.Empty<byte>()));
                else
                    w.List(_proof.Path, (x, r) => x.Bytes(r.ToWire()))
                        .List(_proof.Since.ToList(), (x, kv) => x.Bytes(Convert.FromHexString(kv.Key)).U32((uint)(kv.Value + 1)))
                        .List(_history, (x, h) => x.U64(h.Seq).Bytes(h.Id))
                        .List(_chain, (x, l) => x.Bytes(l.Rotation.ToWire()).Bytes(l.Era?.ToWire() ?? Array.Empty<byte>()).List(l.EraProof, (y, r) => y.Bytes(r.ToWire())));
                if (format == TrustStateFormatUnsettled) w.List(_unsettled, (x, u) => x.Bytes(u.Registry.ToWire()).List(u.History, (y, h) => y.U64(h.Seq).Bytes(h.Id)).Bool(u.Confirmed));
                w.List(_superseded, (x, k) => x.Bytes(k))
                    .List(_refused, (x, r) => x.Bytes(r.ToWire()))
                    .List(_resolvedRoots, (x, k) => x.Bytes(k))
                    .Bytes(Conflict?.Accepted.ToWire() ?? Array.Empty<byte>())
                    .Bytes(Conflict?.Rival.ToWire() ?? Array.Empty<byte>());
                var body = w.ToArray();
                var blob = new byte[body.Length + 1];
                blob[0] = format;
                body.CopyTo(blob, 1);
                return blob;
            }
        }

        /// <summary>
        /// Restores a verifier from <see cref="ExportTrustState"/> for <paramref name="hiveId"/>. The blob is this device's own
        /// local state (kept with the membership, like the original pin), and it is checked on the way in: every rotation's
        /// signature; the last registry signed by the pinned root re-verified against the pin; the current registry re-verified
        /// from it through its proof (a blob from before 0.3.17 has no proof: if the current registry does not verify from the pinned
        /// root's last one, the device keeps that one and catches up by sync). An unresolved conflict stays unresolved.
        /// Throws <see cref="CanonicalFormatException"/> for an unknown format byte, another hive, or a damaged blob: a rotation, a
        /// refused rotation or a conflict contender that does not verify, a chain whose links do not join (each old root is the
        /// previous new root, the first is <paramref name="originalRoot"/> when given, the last new root is the pin).
        /// </summary>
        /// <param name="crypto">The crypto provider.</param>
        /// <param name="hiveId">This device's hive id; a blob for another hive is refused.</param>
        /// <param name="trustState">The blob from <see cref="ExportTrustState"/>.</param>
        /// <param name="originalRoot">The hive's original root (pinned at pairing), to check where the chain starts; or null.</param>
        public static async Task<RegistryVerifier> RestoreAsync(IPortableCrypto crypto, byte[] hiveId, byte[] trustState, byte[]? originalRoot = null)
        {
            if (trustState.Length < 1 || trustState[0] is not (TrustStateFormat or TrustStateFormatWithProof or TrustStateFormatUnsettled))
                throw new CanonicalFormatException($"Unknown trust state format {(trustState.Length < 1 ? "(empty)" : trustState[0].ToString())}.");
            var r = new CanonicalReader(trustState.AsMemory(1)).ExpectTag(DomainTags.TrustState);
            var withProof = trustState[0] != TrustStateFormat;
            var hive = r.Bytes(); var pin = r.Bytes(); var seq = r.U64();
            byte[] currentWire = Array.Empty<byte>(), anchorWire = Array.Empty<byte>();
            List<byte[]> path = new();
            List<(byte[] Key, int Since)> since = new();
            List<RegistryRef> history = new();
            if (withProof)
            {
                path = r.List(x => x.Bytes());
                since = r.List(x => (x.Bytes(), (int)Math.Min(x.U32(), int.MaxValue) - 1));
                history = r.List(x => new RegistryRef(x.U64(), x.Bytes()));
            }
            else { currentWire = r.Bytes(); anchorWire = r.Bytes(); }
            var chain = r.List(x => (Rotation: x.Bytes(), Era: x.Bytes(), EraProof: withProof ? x.List(y => y.Bytes()) : new List<byte[]>()));
            var unsettled = trustState[0] != TrustStateFormatUnsettled ? new List<Unsettled>()
                : r.List(x => new Unsettled(SwarmRegistry.FromWire(x.Bytes()), x.List(y => new RegistryRef(y.U64(), y.Bytes())), x.Bool()));
            var superseded = r.List(x => x.Bytes());
            var refused = r.List(x => x.Bytes());
            var resolvedRoots = r.List(x => x.Bytes());
            var conflictAccepted = r.Bytes(); var conflictRival = r.Bytes();
            r.End();
            if (!hive.AsSpan().SequenceEqual(hiveId)) throw new CanonicalFormatException("The trust state is for another hive.");

            static async Task<RootRotation> Verified(IPortableCrypto c, byte[] wire, string what)
            {
                var rotation = RootRotation.FromWire(wire);
                if (!await SwarmKey.VerifyAsync(c, rotation.EffectiveSigner, rotation.ToSignedBytes(), rotation.Signature).ConfigureAwait(false))
                    throw new CanonicalFormatException($"{what} in the trust state does not verify.");
                return rotation;
            }
            var v = new RegistryVerifier(crypto, hiveId, pin) { RootRotationSeq = seq };
            byte[]? previousNew = null;
            foreach (var (rotationWire, eraWire, eraProof) in chain)
            {
                var rotation = await Verified(crypto, rotationWire, "A rotation").ConfigureAwait(false);
                if (previousNew != null && !rotation.OldRoot.AsSpan().SequenceEqual(previousNew))
                    throw new CanonicalFormatException("The trust state's rotation chain does not join up.");
                previousNew = rotation.NewRoot;
                v._chain.Add(new ChainLink(rotation, eraWire.Length == 0 ? null : SwarmRegistry.FromWire(eraWire), eraProof.Select(SwarmRegistry.FromWire).ToList()));
            }
            // The chain starts at the original root, or (a device paired after a takeover, AcceptHistoryAsync) passes through it.
            if (originalRoot != null && v._chain.Count > 0 && !v._chain[0].Rotation.OldRoot.AsSpan().SequenceEqual(originalRoot)
                && !v._chain.Any(l => l.Rotation.NewRoot.AsSpan().SequenceEqual(originalRoot)))
                throw new CanonicalFormatException("The trust state's rotation chain does not join up with the original root.");
            if (v._chain.Count > 0 && !v._chain[^1].Rotation.NewRoot.AsSpan().SequenceEqual(pin))
                throw new CanonicalFormatException("The trust state's pin is not the end of its rotation chain.");
            if (v._chain.Count == 0 && originalRoot != null && !pin.AsSpan().SequenceEqual(originalRoot))
                throw new CanonicalFormatException("The trust state's pin moved without a rotation.");
            v._superseded.AddRange(superseded);
            foreach (var w in refused) v._refused.Add(await Verified(crypto, w, "A refused rotation").ConfigureAwait(false));
            v._resolvedRoots.AddRange(resolvedRoots);

            // Registries: the anchor against the pin, then the current one from it. Re-verification, not trust in the bytes.
            if (anchorWire.Length > 0 && await v.EvaluateAndAdoptAsync(SwarmRegistry.FromWire(anchorWire)).ConfigureAwait(false) != RegistryDecision.Accepted)
                throw new CanonicalFormatException("The trust state's anchor registry is not signed by its pinned root.");
            if (currentWire.Length > 0 && (v.Current == null || !v.Current.ToWire().AsSpan().SequenceEqual(currentWire)))
            {
                var current = SwarmRegistry.FromWire(currentWire);
                if (await v.EvaluateAndAdoptAsync(current).ConfigureAwait(false) != RegistryDecision.Accepted && v.Current == null) v.TakeEra(currentWire);
            }
            for (int i = 0; i < path.Count; i++)
            {
                if (await v.EvaluateAndAdoptAsync(SwarmRegistry.FromWire(path[i])).ConfigureAwait(false) == RegistryDecision.Accepted) continue;
                if (i > 0 || !v.TakeEra(path[i])) throw new CanonicalFormatException("The trust state's registries do not verify from its pinned root.");
            }
            // Which registry made each owner one (Since) cannot always be seen from the path alone: an owner removed and added again
            // is in both. It decides only what this device sends along as proof, never what it accepts.
            if (since.Count > 0)
            {
                var kept = since.Where(x => x.Since >= -1 && x.Since < v._proof.Path.Count).ToDictionary(x => Convert.ToHexString(x.Key), x => x.Since);
                v._proof = v._proof with { Since = v._proof.Since.ToDictionary(kv => kv.Key, kv => kept.GetValueOrDefault(kv.Key, kv.Value)) };
            }
            if (v.Current != null) v._history = history.Count > 0 && history[^1].Is(RegistryRef.Of(v.Current)) ? history : new() { RegistryRef.Of(v.Current) };
            v._unsettled.AddRange(unsettled);
            if (conflictAccepted.Length > 0 && conflictRival.Length > 0)
                v.Conflict = new RotationConflict(await Verified(crypto, conflictAccepted, "A conflict contender").ConfigureAwait(false),
                    await Verified(crypto, conflictRival, "A conflict contender").ConfigureAwait(false));
            return v;
        }

        // Restoring: right after a root rotation nothing is signed by the new root yet, and the current registry is the era registry
        // that was current then, verified when the rotation was accepted. False when `wire` is not that one.
        private bool TakeEra(byte[] wire)
        {
            if (Current != null || _chain.Count == 0 || _chain[^1].Era is not { } era || !era.ToWire().AsSpan().SequenceEqual(wire)) return false;
            Current = era;
            RebaseProof();
            return true;
        }
    }

    /// <summary>
    /// One link of a rotation chain as it travels: the rotation, its era registry (empty when there is none), and the registries that
    /// prove that one (see <see cref="RegistryVerifier.CurrentProof"/>).
    /// </summary>
    internal sealed record RotationLinkWire(byte[] Rotation, byte[] Era, IReadOnlyList<byte[]> EraProof);

    /// <summary>
    /// A root rotation. A ROOT ROTATION is signed by the current (old) root and names its successor (v1 wire form, no
    /// <see cref="Signer"/>). A TAKEOVER is signed by its new root, a co-owner promoting itself, and is bound to the registry
    /// seq that listed it as an owner (v2 wire form with <see cref="Signer"/> and <see cref="AuthRegistrySeq"/>).
    /// </summary>
    public sealed record RootRotation(byte[] HiveId, byte[] OldRoot, byte[] NewRoot, ulong Seq, byte[] Signature, byte[]? Signer = null, ulong AuthRegistrySeq = 0)
    {
        /// <summary>The key whose signature this rotation carries.</summary>
        public byte[] EffectiveSigner => Signer ?? OldRoot;

        /// <summary>True when signed by someone other than the old root (a co-owner takeover).</summary>
        public bool IsTakeover => Signer != null && !Signer.AsSpan().SequenceEqual(OldRoot);

        /// <summary>The canonical bytes the signature covers.</summary>
        public byte[] ToSignedBytes() => Signer == null
            ? new CanonicalWriter().Tag(DomainTags.RootRotation).Bytes(HiveId).Bytes(OldRoot).Bytes(NewRoot).U64(Seq).U8((byte)SignatureAlgorithm.Ed25519).ToArray()
            : new CanonicalWriter().Tag(DomainTags.RootRotation2).Bytes(HiveId).Bytes(OldRoot).Bytes(NewRoot).U64(Seq).Bytes(Signer).U64(AuthRegistrySeq).U8((byte)SignatureAlgorithm.Ed25519).ToArray();

        /// <summary>The wire form: signed bytes, then the signature.</summary>
        public byte[] ToWire() => new CanonicalWriter().Bytes(ToSignedBytes()).Bytes(Signature).ToArray();

        /// <summary>True when both carry the same signed content and signature.</summary>
        public bool SameAs(RootRotation other) =>
            ToSignedBytes().AsSpan().SequenceEqual(other.ToSignedBytes()) && Signature.AsSpan().SequenceEqual(other.Signature);

        /// <summary>
        /// What a person compares between devices to pick the real contender in a conflict: 16 base32 characters (about 80 bits)
        /// of SHA-256 over <see cref="NewRoot"/> under its own domain tag, in groups of 4. Long enough that grinding a key to
        /// match another's code is impractical (Data); never derived from a device name.
        /// </summary>
        public string ComparisonCode
        {
            get
            {
                var hash = SHA256.HashData(new CanonicalWriter().Tag(DomainTags.RotationCode).Bytes(NewRoot).ToArray());
                const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
                var chars = new char[16];
                ulong bits = 0; int have = 0, at = 0, n = 0;
                while (n < 16)
                {
                    if (have < 5) { bits = (bits << 8) | hash[at++]; have += 8; }
                    chars[n++] = alphabet[(int)((bits >> (have - 5)) & 31)];
                    have -= 5;
                }
                var s = new string(chars);
                return $"{s[..4]}-{s[4..8]}-{s[8..12]}-{s[12..]}";
            }
        }

        /// <summary>Decodes the wire form (format only), v1 or v2.</summary>
        public static RootRotation FromWire(byte[] wire)
        {
            var outer = new CanonicalReader(wire);
            var signed = outer.Bytes();
            var sig = outer.Bytes();
            outer.End();
            CanonicalReader r;
            byte[]? signer = null;
            ulong authSeq = 0;
            byte[] hive, oldRoot, newRoot;
            ulong seq;
            byte alg;
            try
            {
                r = new CanonicalReader(signed).ExpectTag(DomainTags.RootRotation2);
                hive = r.Bytes(); oldRoot = r.Bytes(); newRoot = r.Bytes(); seq = r.U64(); signer = r.Bytes(); authSeq = r.U64(); alg = r.U8();
            }
            catch (CanonicalFormatException)
            {
                r = new CanonicalReader(signed).ExpectTag(DomainTags.RootRotation);
                hive = r.Bytes(); oldRoot = r.Bytes(); newRoot = r.Bytes(); seq = r.U64(); alg = r.U8();
            }
            r.End();
            if (alg != (byte)SignatureAlgorithm.Ed25519) throw new CanonicalFormatException($"Unknown signature algorithm {alg}.");
            return new RootRotation(hive, oldRoot, newRoot, seq, sig, signer, authSeq);
        }

        /// <summary>Creates a root rotation signed by the current root key.</summary>
        public static async Task<RootRotation> CreateSignedAsync(SwarmKey currentRoot, byte[] hiveId, byte[] newRoot, ulong seq)
        {
            var unsigned = new RootRotation(hiveId, currentRoot.PublicKey, newRoot, seq, Array.Empty<byte>());
            return unsigned with { Signature = await currentRoot.SignAsync(unsigned.ToSignedBytes()) };
        }

        /// <summary>
        /// Creates a takeover: <paramref name="coOwner"/> (an active owner in the registry with seq
        /// <paramref name="authRegistrySeq"/>) makes itself the root in place of <paramref name="oldRoot"/>.
        /// </summary>
        public static async Task<RootRotation> CreateTakeoverAsync(SwarmKey coOwner, byte[] hiveId, byte[] oldRoot, ulong seq, ulong authRegistrySeq)
        {
            var unsigned = new RootRotation(hiveId, oldRoot, coOwner.PublicKey, seq, Array.Empty<byte>(), coOwner.PublicKey, authRegistrySeq);
            return unsigned with { Signature = await coOwner.SignAsync(unsigned.ToSignedBytes()) };
        }
    }
}
