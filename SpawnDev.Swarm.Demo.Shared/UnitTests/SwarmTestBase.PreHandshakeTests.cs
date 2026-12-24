using SpawnDev.Swarm.Canonical;
using SpawnDev.Swarm.Coordination;
using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>PLAN-Swarm test 8: before the handshake completes, any non-handshake message closes the CONNECTION.</summary>
    public abstract partial class SwarmTestBase
    {
        /// <summary>
        /// For every kind of message a peer could send before authenticating (each session envelope type, a lease, a handshake
        /// frame out of order, garbage), B's handshake fails on it, B tells A why (a Reject frame reaches A), and the whole
        /// connection closes: A's own swarm-ctl closes too, which on desktop only happens when the peer connection closes
        /// (a data-channel close is local there).
        /// </summary>
        [TestMethod(Timeout = 180_000)]
        public async Task PreHandshake_NonHandshakeMessage_ClosesConnection()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            byte[] Envelope(ushort type, byte[] body) => new CanonicalWriter().U16(type).Bytes(new byte[16]).U64(1).Bytes(body).ToArray();
            var lease = await SwarmLease.CreateSignedAsync(a, s.HiveId, 1, 0, a.PublicKey, 2000);
            var kinds = new (string Name, byte[] Bytes)[]
            {
                ("application envelope", Envelope(0x164, new byte[] { 1, 2, 3 })),
                ("fragment envelope", Envelope(1, new CanonicalWriter().U16(0x164).U32(0).U32(2).Bytes(new byte[8]).ToArray())),
                ("credit envelope", new CanonicalWriter().U16(2).Bytes(new byte[16]).U64(0).Bytes(new CanonicalWriter().U32(8).ToArray()).ToArray()),
                ("goodbye envelope", new CanonicalWriter().U16(3).Bytes(new byte[16]).U64(0).Bytes(new CanonicalWriter().U16(1).ToArray()).ToArray()),
                ("lease envelope", Envelope(SwarmCoordinator.LeaseType, lease.ToWire())),
                ("Proof before Hello", new SwarmFrame(SwarmFrameType.Proof, new byte[64]).ToBytes()),
                ("garbage", Enumerable.Range(0, 1024).Select(i => (byte)(i * 37)).ToArray()),
            };
            // Side by side: A never closes here, as a hostile peer would not, so B waits LastMessageWait for it each time.
            await Task.WhenAll(kinds.Select(async kind =>
            {
                var (name, bytes) = kind;
                using var link = await ConnectAsync();
                link.A.DataChannel.Send(bytes);
                var vb = await PairedVerifierAsync(s, reg);
                var r = await new SwarmHandshake(Crypto, b, vb) { Timeout = TimeSpan.FromSeconds(10) }.RunAsync(link.B);
                Expect(r.Failure is HandshakeFailure.Malformed or HandshakeFailure.UnexpectedFrame,
                    $"{name}: expected Malformed or UnexpectedFrame, got {r.Failure} ({r.Detail})");

                // A hears why: B's Hello first (B spoke before reading), then B's Reject.
                var gotReject = false;
                try
                {
                    using var cts = new CancellationTokenSource(5000);
                    while (!gotReject)
                    {
                        var frame = SwarmFrame.Parse(await link.A.ReceiveAsync(cts.Token));
                        gotReject = frame.Type == SwarmFrameType.Reject;
                    }
                }
                catch (Exception) { }
                Expect(gotReject, $"{name}: A never received B's Reject (closed before it left?)");

                // The connection is gone on both sides, not just B's channel.
                await WaitForAsync(() => link.A.DataChannel.ReadyState == "closed", 10000, $"{name}: A's swarm-ctl to close (B closed the connection)");
            }));
        }
    }
}
