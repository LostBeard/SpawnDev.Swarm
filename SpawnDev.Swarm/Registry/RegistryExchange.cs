using SpawnDev.Swarm.Canonical;

namespace SpawnDev.Swarm.Registry
{
    /// <summary>
    /// How registries and rotation chains travel between devices, shared by the handshake, the registry push
    /// (<see cref="Transport.SwarmRegistrySync"/>) and the relayer. From handshake version <see cref="ProofVersion"/> on a registry
    /// travels with what proves it (<see cref="RegistryVerifier.CurrentProof"/>), so a device that was away while a co-owner was added
    /// can check what that co-owner signed (Worf, 2026-12-24: only the root's own registries could be checked by such a device).
    /// </summary>
    internal static class RegistryExchange
    {
        /// <summary>The oldest handshake version whose messages carry registry proofs.</summary>
        public const ushort ProofVersion = 5;

        /// <summary>The most era-proof registries one chain message carries in all: each may cost the receiver a signature check.</summary>
        public const int MaxEraProofs = 64;

        // The handshake sends the chain as ONE data channel message, and a browser refuses one over 256 KB.
        private const int MaxEraProofBytes = 128 * 1024;

        // A receiver refuses a longer push, and closes the session.
        private const int MaxPushBytes = 4 * 1024 * 1024;

        /// <summary>Registry sync message: { Seq } "I hold this seq": answered with a push when the receiver holds a newer one.</summary>
        public const byte KindOffer = 1;
        /// <summary>Registry sync message: { registry }. The only push a relayer before 0.3.17 understands.</summary>
        public const byte KindPush = 2;
        /// <summary>Registry sync message: { rotation chain, registry } (handshake 4).</summary>
        public const byte KindPushWithChain = 3;
        /// <summary>Registry sync message: { rotation chain with era proofs, registry proof, registry, its history } (handshake <see cref="ProofVersion"/>).</summary>
        public const byte KindPushWithProof = 4;

        /// <summary>A decoded registry sync message.</summary>
        public sealed record SyncMessage(byte Kind, ulong OfferedSeq, IReadOnlyList<RotationLinkWire> Links, IReadOnlyList<byte[]> Proof, byte[] Registry, IReadOnlyList<RegistryRef>? History = null);

        private static byte[] Wire(SwarmRegistry? registry) => registry?.ToWire() ?? Array.Empty<byte>();

        /// <summary>Writes a rotation chain. <paramref name="withProof"/>: the receiver speaks <see cref="ProofVersion"/>.</summary>
        public static CanonicalWriter Chain(this CanonicalWriter w, IReadOnlyList<RegistryVerifier.ChainLink> links, bool withProof)
        {
            if (!withProof) return w.List(links, (x, l) => x.Bytes(l.Rotation.ToWire()).Bytes(Wire(l.Era)));
            // Within the bounds the newest links keep their proofs: a device far behind on an old link can still be served by the root.
            var proofs = new IReadOnlyList<byte[]>[links.Count];
            int count = 0, bytes = 0;
            for (int i = links.Count - 1; i >= 0; i--)
            {
                var wires = links[i].EraProof.Select(r => r.ToWire()).ToList();
                var size = wires.Sum(x => x.Length);
                if (count + wires.Count > MaxEraProofs || bytes + size > MaxEraProofBytes) { proofs[i] = Array.Empty<byte[]>(); continue; }
                (count, bytes, proofs[i]) = (count + wires.Count, bytes + size, wires);
            }
            var at = 0;
            return w.List(links, (x, l) => x.Bytes(l.Rotation.ToWire()).Bytes(Wire(l.Era)).List(proofs[at++], (y, p) => y.Bytes(p)));
        }

        /// <summary>Reads what <see cref="Chain(CanonicalWriter, IReadOnlyList{RegistryVerifier.ChainLink}, bool)"/> wrote.</summary>
        public static List<RotationLinkWire> Chain(this CanonicalReader r, bool withProof)
        {
            var links = r.List(x => new RotationLinkWire(x.Bytes(), x.Bytes(), withProof ? x.List(y => y.Bytes()) : Array.Empty<byte[]>()));
            var proofs = links.Sum(l => l.EraProof.Count);
            if (proofs > MaxEraProofs) throw new CanonicalFormatException($"A rotation chain with {proofs} proof registries exceeds the limit of {MaxEraProofs}.");
            return links;
        }

        /// <summary>Writes which registries the sender's current one follows (<see cref="RegistryVerifier.History"/>).</summary>
        public static CanonicalWriter History(this CanonicalWriter w, IReadOnlyList<RegistryRef> history) => w.List(history, (x, h) => x.U64(h.Seq).Bytes(h.Id));

        /// <summary>Reads what <see cref="History(CanonicalWriter, IReadOnlyList{RegistryRef})"/> wrote.</summary>
        public static List<RegistryRef> History(this CanonicalReader r)
        {
            var history = r.List(x => new RegistryRef(x.U64(), x.Bytes()));
            if (history.Count > RegistryVerifier.MaxHistory) throw new CanonicalFormatException($"A registry history of {history.Count} exceeds the limit of {RegistryVerifier.MaxHistory}.");
            for (int i = 0; i < history.Count; i++)
                if (history[i].Id.Length != 32 || i > 0 && history[i].Seq <= history[i - 1].Seq) throw new CanonicalFormatException("A registry history is not in order.");
            return history;
        }

        /// <summary>The part of <paramref name="history"/> that leads to registry <paramref name="seq"/> (an era registry sent with it).</summary>
        public static IReadOnlyList<RegistryRef>? UpTo(IReadOnlyList<RegistryRef>? history, ulong seq) => history?.Where(h => h.Seq <= seq).ToList();

        /// <summary>An offer: "I hold registry <paramref name="seq"/>".</summary>
        public static byte[] Offer(ulong seq) => new CanonicalWriter().U8(KindOffer).U64(seq).ToArray();

        /// <summary>
        /// A push of what <paramref name="verifier"/> trusts (its chain, or only the link <paramref name="only"/>, and its registry), in the
        /// form a peer that announced <paramref name="peerVersion"/> understands.
        /// </summary>
        public static byte[] Push(RegistryVerifier verifier, ushort peerVersion, RegistryVerifier.ChainLink? only = null)
        {
            var links = only != null ? new[] { only } : verifier.Links;
            var (path, history) = verifier.CurrentWithHistory;
            var registry = path.Count == 0 ? Array.Empty<byte>() : path[^1].ToWire();
            if (peerVersion < ProofVersion) return new CanonicalWriter().U8(KindPushWithChain).Chain(links, withProof: false).Bytes(registry).ToArray();
            var proof = path.Take(path.Count - 1).Select(p => p.ToWire()).ToList();
            // A hive of thousands of devices with many owners made by owners: the next handshake brings the proof, a frame for each registry.
            if (proof.Sum(p => (long)p.Length) > MaxPushBytes / 2) proof.Clear();
            return new CanonicalWriter().U8(KindPushWithProof).Chain(links, withProof: true).List(proof, (w, p) => w.Bytes(p)).Bytes(registry).History(history).ToArray();
        }

        /// <summary>Decodes a registry sync message. A malformed one is an <see cref="InvalidDataException"/>, which closes the session it came on.</summary>
        public static SyncMessage Read(byte[] payload)
        {
            try
            {
                var r = new CanonicalReader(payload, maxLength: MaxPushBytes);
                var kind = r.U8();
                ulong seq = 0;
                IReadOnlyList<RotationLinkWire> links = Array.Empty<RotationLinkWire>();
                IReadOnlyList<byte[]> proof = Array.Empty<byte[]>();
                var registry = Array.Empty<byte>();
                IReadOnlyList<RegistryRef>? history = null;
                switch (kind)
                {
                    case KindOffer: seq = r.U64(); break;
                    case KindPush: registry = r.Bytes(); break;
                    case KindPushWithChain: links = r.Chain(withProof: false); registry = r.Bytes(); break;
                    case KindPushWithProof: links = r.Chain(withProof: true); proof = r.List(x => x.Bytes()); registry = r.Bytes(); history = r.History(); break;
                    default: throw new CanonicalFormatException($"Unknown registry sync kind {kind}.");
                }
                r.End();
                if (proof.Count > RegistryVerifier.MaxProofLength) throw new CanonicalFormatException($"A registry proof of {proof.Count} exceeds the limit of {RegistryVerifier.MaxProofLength}.");
                return new SyncMessage(kind, seq, links, proof, registry, history);
            }
            catch (CanonicalFormatException) { throw new InvalidDataException("malformed registry sync"); }
        }

        /// <summary>
        /// Offers everything in a push to <paramref name="verifier"/>, in the order it can be judged. Returns true when a signature in
        /// it did not verify: the peer is misbehaving. Anything else that is refused is simply not adopted.
        /// </summary>
        public static async Task<bool> ApplyPushAsync(RegistryVerifier verifier, SyncMessage push)
        {
            var badSignature = false;
            // A device pinned after a takeover takes the part of the chain that leads to its pin as history (Lore).
            var history = await verifier.AcceptHistoryAsync(push.Links);
            foreach (var link in push.Links.Skip(history))
            {
                if (link.Era.Length > 0)
                {
                    SwarmRegistry era;
                    try { era = SwarmRegistry.FromWire(link.Era); } catch (CanonicalFormatException) { throw new InvalidDataException("malformed registry sync"); }
                    if (verifier.Current == null || verifier.Current.Seq < era.Seq)
                        badSignature |= await verifier.AcceptAsync(link.Era, link.EraProof, UpTo(push.History, era.Seq)) == RegistryDecision.BadSignature;
                }
                badSignature |= await verifier.AcceptRootRotationAsync(link.Rotation, link.Era, link.EraProof) == RegistryDecision.BadSignature;
            }
            if (push.Registry.Length > 0) badSignature |= await verifier.AcceptAsync(push.Registry, push.Proof, push.History) == RegistryDecision.BadSignature;
            return badSignature;
        }
    }
}
