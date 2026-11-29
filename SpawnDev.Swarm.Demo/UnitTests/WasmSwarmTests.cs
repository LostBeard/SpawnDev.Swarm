using SpawnDev.SpawnJS;
using SpawnDev.SpawnJS.Cryptography;
using SpawnDev.Swarm.Demo.Shared.UnitTests;

namespace SpawnDev.Swarm.Demo.UnitTests
{
    /// <summary>The shared Swarm tests on the browser lane, against the browser's SubtleCrypto and RTCPeerConnection.</summary>
    public class WasmSwarmTests : SwarmTestBase
    {
        public WasmSwarmTests(BrowserWASMCrypto crypto) : base(crypto) { }

        /// <summary>The test server's embedded tracker, at this page's origin.</summary>
        protected override string TrackerUrl =>
            SpawnJSRuntime.Instance.Get<string>("window.location.origin").Replace("https://", "wss://").Replace("http://", "ws://") + "/announce";
    }
}
