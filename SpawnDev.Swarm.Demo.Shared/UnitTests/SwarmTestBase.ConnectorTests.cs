using SpawnDev.Swarm.Handshake;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>SwarmConnector through the test server's real WebTorrent-protocol tracker (wss://.../announce).</summary>
    public abstract partial class SwarmTestBase
    {
        /// <summary>The tracker this lane signals through.</summary>
        protected abstract string TrackerUrl { get; }

        /// <summary>The tracker socket's options on this lane (the desktop lane pins the test server's certificate).</summary>
        protected virtual Action<System.Net.WebSockets.ClientWebSocketOptions>? TrackerSocketOptions => null;

        /// <summary>Two enrolled devices meet through the tracker; each gets one authenticated session for the other, and a message crosses.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Connector_TwoDevices_GetSessions()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            var aSession = new TaskCompletionSource<SwarmSession>(TaskCreationOptions.RunContinuationsAsynchronously);
            var bSession = new TaskCompletionSource<SwarmSession>(TaskCreationOptions.RunContinuationsAsynchronously);
            var bGot = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            var failures = new List<string>();
            await using var ca = new SwarmConnector(Crypto, a, await PairedVerifierAsync(s, reg), TrackerUrl)
            {
                ConfigureSocket = TrackerSocketOptions,
                OnSession = ses => { ses.Start(); aSession.TrySetResult(ses); return Task.CompletedTask; },
            };
            await using var cb = new SwarmConnector(Crypto, b, await PairedVerifierAsync(s, reg), TrackerUrl)
            {
                ConfigureSocket = TrackerSocketOptions,
                OnSession = ses => { ses.Register(0x164, SwarmRole.Worker, m => { bGot.TrySetResult(m.Payload); return Task.CompletedTask; }); ses.Start(); bSession.TrySetResult(ses); return Task.CompletedTask; },
            };
            ca.OnHandshakeFailed += r => { lock (failures) failures.Add($"A: {r.Failure} {r.Detail}"); };
            cb.OnHandshakeFailed += r => { lock (failures) failures.Add($"B: {r.Failure} {r.Detail}"); };
            await ca.StartAsync();
            await cb.StartAsync();
            var sa = await Within(aSession.Task, 45000, $"A's session (failures: {string.Join(" | ", failures)})");
            var sb = await Within(bSession.Task, 45000, $"B's session (failures: {string.Join(" | ", failures)})");
            Expect(sa.PeerDevicePublicKey.AsSpan().SequenceEqual(b.PublicKey), "A's session is not with B");
            Expect(sb.PeerDevicePublicKey.AsSpan().SequenceEqual(a.PublicKey), "B's session is not with A");
            await sa.SendAsync(0x164, new byte[] { 7, 7, 7 });
            var got = await Within(bGot.Task, 15000, "the message from A");
            Expect(got.AsSpan().SequenceEqual(new byte[] { 7, 7, 7 }), "wrong payload");
        }

        /// <summary>A device that is not enrolled meets an enrolled one through the tracker; the enrolled side refuses it and no session is created.</summary>
        [TestMethod(Timeout = 90_000)]
        public async Task Connector_UnenrolledDevice_Refused()
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var stranger = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey) });
            var aFailed = new TaskCompletionSource<SwarmHandshakeResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            var aSessions = 0;
            await using var ca = new SwarmConnector(Crypto, a, await PairedVerifierAsync(s, reg), TrackerUrl)
            {
                ConfigureSocket = TrackerSocketOptions,
                OnSession = ses => { Interlocked.Increment(ref aSessions); return Task.CompletedTask; },
            };
            ca.OnHandshakeFailed += r => aFailed.TrySetResult(r);
            // The stranger holds the same (public) registry, so it reaches the same room and gets as far as the handshake.
            await using var cs = new SwarmConnector(Crypto, stranger, await PairedVerifierAsync(s, reg), TrackerUrl) { ConfigureSocket = TrackerSocketOptions };
            await ca.StartAsync();
            await cs.StartAsync();
            var r = await Within(aFailed.Task, 45000, "A to refuse the stranger");
            Expect(r.Failure == HandshakeFailure.PeerNotEnrolled, $"expected PeerNotEnrolled, got {r.Failure} ({r.Detail})");
            await Task.Delay(1000);
            Expect(aSessions == 0, $"A created {aSessions} session(s) for an unenrolled device");
        }
    }
}
