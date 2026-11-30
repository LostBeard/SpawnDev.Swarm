using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>
    /// The public in-process link (<see cref="SwarmLink"/>), which consumers such as SpawnGen's M4 gate use to test over real
    /// sessions. Every session and coordinator test in this suite also connects through it.
    /// </summary>
    public abstract partial class SwarmTestBase
    {
        /// <summary>
        /// SwarmLink gives each side an authenticated session with the OTHER device, created but not started: a message crosses
        /// both ways on swarm-ctl and a 1 MiB one on swarm-bulk, and disposing the link closes both sessions.
        /// </summary>
        [TestMethod(Timeout = 60_000)]
        public async Task SwarmLink_ConnectsAuthenticatedPair()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var link = await SwarmLink.ConnectAsync(Crypto, a, await PairedVerifierAsync(s, reg), b, await PairedVerifierAsync(s, reg));
            try
            {
                Expect(link.A.PeerDevicePublicKey.AsSpan().SequenceEqual(b.PublicKey), "A's session is not with B");
                Expect(link.B.PeerDevicePublicKey.AsSpan().SequenceEqual(a.PublicKey), "B's session is not with A");
                var aGot = new TaskCompletionSource<SwarmMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
                var bGot = new TaskCompletionSource<SwarmMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
                link.A.Register(0x164, SwarmRole.Worker, m => { aGot.TrySetResult(m); return Task.CompletedTask; });
                link.B.Register(0x164, SwarmRole.Worker, m => { bGot.TrySetResult(m); return Task.CompletedTask; });
                link.A.Start(); link.B.Start();
                var big = new byte[1024 * 1024];
                for (int i = 0; i < big.Length; i++) big[i] = (byte)(i * 7);
                await link.A.SendAsync(0x164, big, SwarmChannelKind.Bulk);
                await link.B.SendAsync(0x164, new byte[] { 9, 8, 7 });
                var atB = await Within(bGot.Task, 20000, "A's 1 MiB message at B");
                var atA = await Within(aGot.Task, 20000, "B's message at A");
                Expect(atB.Channel == SwarmChannelKind.Bulk && atB.Payload.AsSpan().SequenceEqual(big), "the 1 MiB message did not arrive intact on swarm-bulk");
                Expect(atA.Channel == SwarmChannelKind.Control && atA.Payload.AsSpan().SequenceEqual(new byte[] { 9, 8, 7 }), "B's message did not arrive intact on swarm-ctl");
            }
            finally { link.Dispose(); }
            Expect(link.A.Closed.IsCompleted && link.B.Closed.IsCompleted, "disposing the link left a session open");
        }

        /// <summary>A device missing from the other's registry fails the link with the handshake's reason; no session is handed out.</summary>
        [TestMethod(Timeout = 60_000)]
        public async Task SwarmLink_UnenrolledDevice_Throws()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var stranger = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey) });
            try
            {
                using var link = await SwarmLink.ConnectAsync(Crypto, a, await PairedVerifierAsync(s, reg), stranger, await PairedVerifierAsync(s, reg));
                throw new Exception("SwarmLink connected an unenrolled device");
            }
            catch (InvalidOperationException ex)
            {
                Expect(ex.Message.Contains("handshake failed") && ex.Message.Contains("PeerNotEnrolled"), $"wrong failure: {ex.Message}");
            }
        }
    }
}
