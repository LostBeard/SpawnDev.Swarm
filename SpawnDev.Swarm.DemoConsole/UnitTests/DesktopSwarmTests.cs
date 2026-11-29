using SpawnDev.SpawnJS.Cryptography;
using SpawnDev.Swarm.Demo.Shared.UnitTests;

namespace SpawnDev.Swarm.DemoConsole.UnitTests
{
    /// <summary>The shared Swarm tests on the desktop lane, against System.Security.Cryptography.</summary>
    public class DesktopSwarmTests : SwarmTestBase
    {
        public DesktopSwarmTests(DotNetCrypto crypto) : base(crypto) { }
    }
}
