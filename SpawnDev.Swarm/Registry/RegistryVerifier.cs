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
        /// <summary>The sequence is not greater than the current verified one (for a rotation: it is the one already accepted).</summary>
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

        private sealed record ChainLink(RootRotation Rotation, SwarmRegistry? Era);

        /// <summary>This device's hive id (derived from the original root; it survives root rotation).</summary>
        public byte[] HiveId { get; }

        /// <summary>The pinned root owner public key. It changes only through <see cref="AcceptRootRotationAsync"/> or <see cref="ResolveConflictAsync"/>.</summary>
        public byte[] PinnedRoot { get; private set; }

        /// <summary>The current verified registry, or null before the first one is accepted.</summary>
        public SwarmRegistry? Current { get; private set; }

        /// <summary>The sequence of the last accepted root rotation (0 when none).</summary>
        public ulong RootRotationSeq { get; private set; }

        /// <summary>The accepted rotations, oldest first.</summary>
        public IReadOnlyList<RootRotation> RotationChain => _chain.Select(l => l.Rotation).ToList();

        /// <summary>
        /// The accepted rotations, oldest first, each with its era registry (the one current when it was accepted; for a takeover
        /// the registry that authorised it). The handshake sends these so a peer pinned to an older root can follow.
        /// </summary>
        public IReadOnlyList<(RootRotation Rotation, SwarmRegistry? Era)> RotationLinks => _chain.Select(l => (l.Rotation, l.Era)).ToList();

        /// <summary>The rotations an owner refused when resolving conflicts on this device (refused again whenever re-delivered).</summary>
        public IReadOnlyList<RootRotation> RefusedRotations => _refused.ToList();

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
        }

        /// <summary>
        /// Raised after a registry is adopted as <see cref="Current"/> (always strictly newer than the one before), whichever path delivered
        /// it: a handshake, pairing, relayed sync or the app. Lets an app keep the newest registry for its next start (a member that only
        /// kept registries handed to it directly restarted with an older one; Lore, 2026-12-01). Raised synchronously on the accepting
        /// path: handlers must return quickly and not throw (an exception is swallowed so it never fails that path).
        /// </summary>
        public event Action<SwarmRegistry>? Accepted;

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

        private void RaiseChanged()
        {
            if (TrustStateChanged is not { } handlers) return;
            foreach (Action h in handlers.GetInvocationList()) { try { h(); } catch { } }
        }

        /// <summary>Checks a registry against every rule and adopts it as <see cref="Current"/> only when all pass.</summary>
        public async Task<RegistryDecision> AcceptAsync(byte[] registryWire)
        {
            SwarmRegistry candidate;
            try { candidate = SwarmRegistry.FromWire(registryWire); }
            catch (CanonicalFormatException) { return RegistryDecision.Malformed; }

            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                var decision = await AcceptCoreAsync(candidate).ConfigureAwait(false);
                if (decision == RegistryDecision.Accepted)
                {
                    // A held takeover may be authorised now.
                    // Known owners first. Two held takeovers that both become valid are two owners taking over at once: the
                    // first is accepted and the second raises the conflict, as it would arriving any other way.
                    var current = Current!;
                    foreach (var held in _pending.Values.SelectMany(l => l).OrderBy(h => current.IsActiveOwner(h.EffectiveSigner) ? 0 : 1).ToList())
                        await AcceptRotationCoreAsync(held, null).ConfigureAwait(false);
                }
                return decision;
            }
            finally { _gate.Release(); }
        }

        private async Task<RegistryDecision> AcceptCoreAsync(SwarmRegistry candidate)
        {
            var decision = await EvaluateAsync(candidate).ConfigureAwait(false);
            if (decision != RegistryDecision.Accepted) return decision;
            Current = candidate;
            if (candidate.Signer.AsSpan().SequenceEqual(PinnedRoot))
            {
                _anchor = candidate;
                // The new root may list a superseded root as an owner again on purpose.
                _superseded.RemoveAll(k => candidate.IsActiveOwner(k));
            }
            Raise(Accepted, candidate);
            RaiseChanged();
            return RegistryDecision.Accepted;
        }

        private async Task<RegistryDecision> EvaluateAsync(SwarmRegistry candidate)
        {
            // 1. Same hive.
            if (!candidate.HiveId.AsSpan().SequenceEqual(HiveId)) return RegistryDecision.WrongHive;

            // While a fork is unresolved, nothing is trusted to move forward.
            if (IsConflicted) return RegistryDecision.Conflicted;

            // 2. Strictly newer than the current verified registry. The first one must have seq >= 1.
            if (Current != null ? candidate.Seq <= Current.Seq : candidate.Seq == 0) return RegistryDecision.NotNewer;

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
        public async Task<RegistryDecision> AcceptRootRotationAsync(byte[] rotationWire, byte[]? eraRegistryWire = null)
        {
            RootRotation rotation;
            SwarmRegistry? era = null;
            try
            {
                rotation = RootRotation.FromWire(rotationWire);
                if (eraRegistryWire is { Length: > 0 }) era = SwarmRegistry.FromWire(eraRegistryWire);
            }
            catch (CanonicalFormatException) { return RegistryDecision.Malformed; }
            await _gate.WaitAsync().ConfigureAwait(false);
            try { return await AcceptRotationCoreAsync(rotation, era).ConfigureAwait(false); }
            finally { _gate.Release(); }
        }

        private async Task<RegistryDecision> AcceptRotationCoreAsync(RootRotation rotation, SwarmRegistry? suppliedEra)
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
                if (rotation.IsTakeover && suppliedEra != null && (rivalEra == null || suppliedEra.Seq > rivalEra.Seq)
                    && await IsValidSuccessorAsync(suppliedEra, link.Rotation.OldRoot, rivalEra).ConfigureAwait(false))
                    rivalEra = suppliedEra;
                // Only a rival valid in that root's era raises a conflict; junk would otherwise freeze a hive for free (Data).
                var validity = await ValidateAsync(rotation, rivalEra, rivalCheck: true).ConfigureAwait(false);
                if (validity != RegistryDecision.Accepted) return validity;
                if (Conflict == null)
                {
                    Conflict = new RotationConflict(link.Rotation, rotation);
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

            _chain.Add(new ChainLink(rotation, Current));
            if (rotation.IsTakeover) _superseded.Add((byte[])rotation.OldRoot.Clone());
            _pending.Clear(); // the pin moved: nothing held for an older root applies any more
            PinnedRoot = (byte[])rotation.NewRoot.Clone();
            RootRotationSeq = rotation.Seq;
            _anchor = null; // nothing is signed by the new root yet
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
        public async Task<int> AcceptHistoryAsync(IReadOnlyList<(byte[] Rotation, byte[] Era)> links)
        {
            if (links.Count == 0) return 0;
            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                if (_chain.Count > 0) return 0;
                var parsed = new List<(RootRotation Rotation, SwarmRegistry? Era)>();
                foreach (var (rotationWire, eraWire) in links)
                {
                    try { parsed.Add((RootRotation.FromWire(rotationWire), eraWire.Length == 0 ? null : SwarmRegistry.FromWire(eraWire))); }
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
                for (int i = 0; i <= end; i++)
                {
                    _chain.Add(new ChainLink(parsed[i].Rotation, parsed[i].Era));
                    if (parsed[i].Rotation.IsTakeover) _superseded.Add((byte[])parsed[i].Rotation.OldRoot.Clone());
                }
                RootRotationSeq = Math.Max(RootRotationSeq, parsed[end].Rotation.Seq);
                // The pinned root's own registry may list a superseded root as an owner again on purpose (as in AcceptCoreAsync).
                if (Current != null && Current.Signer.AsSpan().SequenceEqual(PinnedRoot)) _superseded.RemoveAll(k => Current.IsActiveOwner(k));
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

                if (ReferenceEquals(keep, conflict.Rival))
                {
                    var index = _chain.FindIndex(l => l.Rotation.SameAs(conflict.Accepted));
                    var era = _chain[index].Era;
                    _chain.RemoveRange(index, _chain.Count - index);
                    _chain.Add(new ChainLink(keep, era));
                    Current = era;
                    _anchor = null;
                    PinnedRoot = (byte[])keep.NewRoot.Clone();
                    RootRotationSeq = keep.Seq;
                    _superseded.Clear();
                    foreach (var l in _chain.Where(l => l.Rotation.IsTakeover)) _superseded.Add((byte[])l.Rotation.OldRoot.Clone());
                }
                _refused.Add(drop);
                _resolvedRoots.Add((byte[])conflict.Accepted.OldRoot.Clone());
                _pending.Clear();
                Conflict = null;
            }
            finally { _gate.Release(); }
            if (ConflictResolved is { } handlers)
                foreach (Action<RotationConflict, RootRotation> h in handlers.GetInvocationList()) { try { h(conflict, keep); } catch { } }
            RaiseChanged();
        }

        // ------------------------------------------------------------------ trust state

        /// <summary>The leading format byte of <see cref="ExportTrustState"/>. A blob with another value is refused, never misread.</summary>
        public const byte TrustStateFormat = 1;

        /// <summary>
        /// Everything this device trusts, as one blob to keep next to the membership: the pin, the rotation chain with each
        /// rotation's era registry, the current registry and the last one signed by the pinned root, superseded roots, refused
        /// rotations, and an unresolved conflict (so a restart cannot forget it; Data). Restore with <see cref="RestoreAsync"/>.
        /// </summary>
        public byte[] ExportTrustState()
        {
            var w = new CanonicalWriter().Tag(DomainTags.TrustState)
                .Bytes(HiveId).Bytes(PinnedRoot).U64(RootRotationSeq)
                .Bytes(Current?.ToWire() ?? Array.Empty<byte>())
                .Bytes(_anchor?.ToWire() ?? Array.Empty<byte>())
                .List(_chain, (x, l) => x.Bytes(l.Rotation.ToWire()).Bytes(l.Era?.ToWire() ?? Array.Empty<byte>()))
                .List(_superseded, (x, k) => x.Bytes(k))
                .List(_refused, (x, r) => x.Bytes(r.ToWire()))
                .List(_resolvedRoots, (x, k) => x.Bytes(k))
                .Bytes(Conflict?.Accepted.ToWire() ?? Array.Empty<byte>())
                .Bytes(Conflict?.Rival.ToWire() ?? Array.Empty<byte>());
            var body = w.ToArray();
            var blob = new byte[body.Length + 1];
            blob[0] = TrustStateFormat;
            body.CopyTo(blob, 1);
            return blob;
        }

        /// <summary>
        /// Restores a verifier from <see cref="ExportTrustState"/> for <paramref name="hiveId"/>. The blob is this device's own
        /// local state (kept with the membership, like the original pin), and it is checked on the way in: every rotation's
        /// signature; the last registry signed by the pinned root re-verified against the pin; the current registry re-verified
        /// from it (if that fails, the device keeps the anchor and catches up by sync). An unresolved conflict stays unresolved.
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
            if (trustState.Length < 1 || trustState[0] != TrustStateFormat)
                throw new CanonicalFormatException($"Unknown trust state format {(trustState.Length < 1 ? "(empty)" : trustState[0].ToString())}.");
            var r = new CanonicalReader(trustState.AsMemory(1)).ExpectTag(DomainTags.TrustState);
            var hive = r.Bytes(); var pin = r.Bytes(); var seq = r.U64();
            var currentWire = r.Bytes(); var anchorWire = r.Bytes();
            var chain = r.List(x => (Rotation: x.Bytes(), Era: x.Bytes()));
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
            foreach (var (rotationWire, eraWire) in chain)
            {
                var rotation = await Verified(crypto, rotationWire, "A rotation").ConfigureAwait(false);
                if (previousNew != null && !rotation.OldRoot.AsSpan().SequenceEqual(previousNew))
                    throw new CanonicalFormatException("The trust state's rotation chain does not join up.");
                previousNew = rotation.NewRoot;
                v._chain.Add(new ChainLink(rotation, eraWire.Length == 0 ? null : SwarmRegistry.FromWire(eraWire)));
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
            if (anchorWire.Length > 0 && await v.AcceptCoreAsync(SwarmRegistry.FromWire(anchorWire)).ConfigureAwait(false) != RegistryDecision.Accepted)
                throw new CanonicalFormatException("The trust state's anchor registry is not signed by its pinned root.");
            if (currentWire.Length > 0 && (v.Current == null || !v.Current.ToWire().AsSpan().SequenceEqual(currentWire)))
            {
                var current = SwarmRegistry.FromWire(currentWire);
                if (await v.AcceptCoreAsync(current).ConfigureAwait(false) != RegistryDecision.Accepted && v.Current == null
                    && v._chain.Count > 0 && v._chain[^1].Era is { } era && era.ToWire().AsSpan().SequenceEqual(currentWire))
                {
                    // Right after a takeover nothing is signed by the new root yet: the current registry is the era registry that
                    // authorised it, verified when the rotation was accepted.
                    v.Current = era;
                }
            }
            if (conflictAccepted.Length > 0 && conflictRival.Length > 0)
                v.Conflict = new RotationConflict(await Verified(crypto, conflictAccepted, "A conflict contender").ConfigureAwait(false),
                    await Verified(crypto, conflictRival, "A conflict contender").ConfigureAwait(false));
            return v;
        }
    }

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
