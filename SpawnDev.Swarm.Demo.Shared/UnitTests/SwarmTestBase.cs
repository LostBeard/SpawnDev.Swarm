using SpawnDev.SpawnJS.Cryptography;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>
    /// Tests shared by both lanes. The browser lane passes <c>BrowserWASMCrypto</c> (SubtleCrypto) and the desktop lane
    /// passes <c>DotNetCrypto</c>, so every test runs once against each platform's real crypto.
    /// </summary>
    public abstract partial class SwarmTestBase
    {
        /// <summary>The platform's crypto.</summary>
        protected IPortableCrypto Crypto { get; }

        protected SwarmTestBase(IPortableCrypto crypto)
        {
            Crypto = crypto;
        }

        protected static void Expect(bool condition, string message)
        {
            if (!condition) throw new Exception(message);
        }

        protected static string Hex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();
    }
}
