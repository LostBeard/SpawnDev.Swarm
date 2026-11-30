using SpawnDev.RTC;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;
using SpawnDev.UnitTesting;

namespace SpawnDev.Swarm.Demo.Shared.UnitTests
{
    /// <summary>Bulk throughput over a real session (Lore, 2026-11-30: a 32 MB slice took 5 min 51 s on the desktop lane).</summary>
    public abstract partial class SwarmTestBase
    {
        private async Task<double> MeasureBulkMBpsAsync(RTCPeerConnectionConfig? config, int totalBytes, int messageBytes)
        {
            var s = await NewSwarmAsync();
            var a = await SwarmKey.GenerateAsync(Crypto);
            var b = await SwarmKey.GenerateAsync(Crypto);
            var reg = await RegistryAsync(s, 1, new[] { Member(a.PublicKey), Member(b.PublicKey) });
            using var link = await SwarmLink.ConnectAsync(Crypto, a, await PairedVerifierAsync(s, reg), b, await PairedVerifierAsync(s, reg), rtcConfig: config);
            long received = 0;
            var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            link.B.Register(0x164, SwarmRole.Worker, m => { if (Interlocked.Add(ref received, m.Payload.Length) >= totalBytes) done.TrySetResult(); return Task.CompletedTask; });
            link.A.Start(); link.B.Start();
            var payload = new byte[messageBytes];
            var sw = System.Diagnostics.Stopwatch.StartNew();
            for (int sent = 0; sent < totalBytes; sent += messageBytes) await link.A.SendAsync(0x164, payload, SwarmChannelKind.Bulk);
            if (await Task.WhenAny(done.Task, Task.Delay(TimeSpan.FromMinutes(3))) != done.Task) throw new Exception($"only {received} of {totalBytes} bytes arrived in 3 minutes");
            return totalBytes / 1e6 / sw.Elapsed.TotalSeconds;
        }

        /// <summary>
        /// Bulk throughput over a real Swarm session, default SCTP settings against LAN tuning (desktop only: the browser's native stack
        /// tunes itself). Prints both; requires the tuned link to reach 2 MB/s. Measured 2026-11-30: see the plan.
        /// </summary>
        [TestMethod(Timeout = 600_000)]
        public async Task Bench_BulkThroughput()
        {
            var tuned = new RTCPeerConnectionConfig { X_SctpMaxBurst = 64, X_SctpBurstPeriodMilliseconds = 10 };
            var mbpsTuned = await MeasureBulkMBpsAsync(tuned, 8_000_000, 256 * 1024);
            var mbpsDefault = await MeasureBulkMBpsAsync(null, 2_000_000, 256 * 1024);
            Console.WriteLine($"BENCH bulk: default {mbpsDefault:F2} MB/s, tuned (MaxBurst 64, period 10 ms) {mbpsTuned:F2} MB/s");
            // Extra settings to try, desktop: SWARM_BENCH_BURSTS="128:5;256:1" (MaxBurst:PeriodMs).
            foreach (var pair in (Environment.GetEnvironmentVariable("SWARM_BENCH_BURSTS") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = pair.Split(':');
                var cfg = new RTCPeerConnectionConfig { X_SctpMaxBurst = int.Parse(parts[0]), X_SctpBurstPeriodMilliseconds = int.Parse(parts[1]) };
                Console.WriteLine($"BENCH bulk: MaxBurst {parts[0]}, period {parts[1]} ms: {await MeasureBulkMBpsAsync(cfg, 16_000_000, 256 * 1024):F2} MB/s");
            }
            Expect(mbpsTuned >= 2.0, $"tuned bulk throughput {mbpsTuned:F2} MB/s is under 2 MB/s (default {mbpsDefault:F2} MB/s)");
        }
    }
}
