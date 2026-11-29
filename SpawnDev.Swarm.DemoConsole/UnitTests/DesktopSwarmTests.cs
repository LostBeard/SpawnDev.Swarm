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

        /// <summary>
        /// Pins the test server's certificate by its SHA-256 (TEST_SERVER_CERT_SHA256, set by the harness): accepted only when it
        /// is that exact certificate, so the lane does not depend on the machine trusting it (GATEGAMER does not, 2026-11-29).
        /// </summary>
        protected override Action<System.Net.WebSockets.ClientWebSocketOptions>? TrackerSocketOptions
        {
            get
            {
                var pin = Environment.GetEnvironmentVariable("TEST_SERVER_CERT_SHA256")
                    ?? throw new InvalidOperationException("TEST_SERVER_CERT_SHA256 is not set; run the desktop tests through PlaywrightMultiTest.");
                return o => o.RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                    errors == System.Net.Security.SslPolicyErrors.None
                    || (cert != null && string.Equals(cert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256), pin, StringComparison.OrdinalIgnoreCase));
            }
        }
    }
}
