using SpawnDev.SpawnJS.Cryptography;
using SpawnDev.Swarm.Demo.Shared.UnitTests;

namespace SpawnDev.Swarm.DemoConsole.UnitTests
{
    /// <summary>The shared Swarm tests on the desktop lane, against System.Security.Cryptography and the SIPSorcery fork.</summary>
    public class DesktopSwarmTests : SwarmTestBase
    {
        public DesktopSwarmTests(DotNetCrypto crypto) : base(crypto) { }

        /// <summary>The test server's embedded tracker; the harness passes its URL as TEST_SERVER_URL.</summary>
        protected override string TrackerUrl
        {
            get
            {
                var baseUrl = Environment.GetEnvironmentVariable("TEST_SERVER_URL")
                    ?? throw new InvalidOperationException("TEST_SERVER_URL is not set; run the desktop tests through PlaywrightMultiTest.");
                return baseUrl.TrimEnd('/').Replace("https://", "wss://").Replace("http://", "ws://") + "/announce";
            }
        }
    }
}
