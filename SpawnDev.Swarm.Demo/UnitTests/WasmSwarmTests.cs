using SpawnDev.SpawnJS.Cryptography;
using SpawnDev.Swarm.Demo.Shared.UnitTests;

namespace SpawnDev.Swarm.Demo.UnitTests
{
    /// <summary>The shared Swarm tests on the browser lane, against the browser's SubtleCrypto.</summary>
    public class WasmSwarmTests : SwarmTestBase
    {
        public WasmSwarmTests(BrowserWASMCrypto crypto) : base(crypto) { }
    }
}
