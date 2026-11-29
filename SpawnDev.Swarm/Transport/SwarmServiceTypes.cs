using SpawnDev.Swarm.Registry;

namespace SpawnDev.Swarm.Transport
{
    /// <summary>
    /// The ONE table of Swarm's own service message types (16 to 255) and the minimum role a sender needs for each (PLAN-Swarm,
    /// "Authorization: one gate, nothing is exempt"). <see cref="SwarmSession.RegisterService"/> reads the role from here, so a
    /// service type without a row cannot be registered; the authorization table test enumerates every constant below and fails
    /// when one has no row.
    /// </summary>
    public static class SwarmServiceTypes
    {
        /// <summary>The coordinator lease (<see cref="Coordination.SwarmLease"/>): only a member that may coordinate sends one.</summary>
        public const ushort Lease = 16;

        /// <summary>Minimum sender role per service type.</summary>
        public static IReadOnlyDictionary<ushort, SwarmRole> MinimumRole { get; } = new Dictionary<ushort, SwarmRole>
        {
            [Lease] = SwarmRole.Coordinator,
        };
    }
}
