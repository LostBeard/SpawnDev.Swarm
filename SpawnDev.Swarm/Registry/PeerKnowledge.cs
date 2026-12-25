namespace SpawnDev.Swarm.Registry
{
    /// <summary>
    /// What a peer knows of the hive when its handshake ends: what it said itself and what it was told. The two sides compare their
    /// registries early in the handshake, and a session gets pushes only once <see cref="Transport.SwarmRegistrySync"/> has it; without
    /// this, what a device adopted in between never reached that peer (Worf, 2026-12-25: an owner that signed its change again at once).
    /// </summary>
    internal sealed class PeerKnowledge
    {
        private readonly List<RegistryRef> _holds = new(), _line = new();
        private readonly List<byte[]> _rotations = new();
        private readonly RotationConflict? _conflict;

        /// <param name="conflict">This device's conflict before its chain was sent: a later one is news.</param>
        public PeerKnowledge(RotationConflict? conflict) => _conflict = conflict;

        /// <summary>The peer has this registry.</summary>
        public void Holds(RegistryRef registry) => _holds.Add(registry);

        /// <summary>The peer knows that these registries follow each other.</summary>
        public void Line(IEnumerable<RegistryRef> history) => _line.AddRange(history);

        /// <summary>The peer has seen these rotations.</summary>
        public void Rotations(IEnumerable<byte[]> wires) => _rotations.AddRange(wires);

        /// <summary>Whether <paramref name="verifier"/> holds something by now that a push would tell a peer of <paramref name="peerVersion"/>.</summary>
        public bool Lacks(RegistryVerifier verifier, ushort peerVersion)
        {
            var (path, history) = verifier.CurrentWithHistory;
            if (path.Count > 0 && !_holds.Any(RegistryRef.Of(path[^1]).Is)) return true;
            if (verifier.Links.Any(l => !Knows(l.Rotation))) return true;
            return peerVersion >= RegistryExchange.ProofVersion && history.Any(h => !_line.Any(h.Is));
        }

        /// <summary>The conflict that <paramref name="verifier"/> has met since, or null. Not one with a rotation that came from the peer.</summary>
        public RotationConflict? NewConflict(RegistryVerifier verifier) =>
            verifier.Conflict is { } now && !ReferenceEquals(now, _conflict) && !Knows(now.Rival) ? now : null;

        private bool Knows(RootRotation rotation) { var wire = rotation.ToWire(); return _rotations.Any(r => r.AsSpan().SequenceEqual(wire)); }
    }
}
