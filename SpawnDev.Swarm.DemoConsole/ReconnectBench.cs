using System.Diagnostics;
using System.Text.Json;
using SpawnDev.SpawnJS.Cryptography;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;

namespace SpawnDev.Swarm.DemoConsole
{
    /// <summary>
    /// Measures what the coordinator lease duration L must cover (PLAN-Swarm open item 3: "measured against real reconnect times,
    /// not picked by hand"), on a real tracker, with the peer in its OWN process:
    /// <list type="bullet">
    /// <item>connect: a fresh peer process starting to an authenticated session (what a restarted coordinator costs);</item>
    /// <item>detect: the peer process KILLED (no goodbye, no SCTP ABORT, like a crash or a pulled cable) to the survivor's session
    /// closing (how long a dead coordinator still looks online).</item>
    /// </list>
    /// Usage: <c>SpawnDev.Swarm.DemoConsole bench-reconnect &lt;trackerUrl&gt; [rounds]</c>; the peer side is <c>bench-peer</c>.
    /// </summary>
    internal static class ReconnectBench
    {
        public static async Task<int> RunAsync(string trackerUrl, int rounds)
        {
            var crypto = new DotNetCrypto();
            var root = await SwarmKey.GenerateAsync(crypto);
            var hiveId = await SwarmKey.HiveIdAsync(crypto, root.PublicKey);
            var a = await SwarmKey.GenerateAsync(crypto);
            var members = new List<SwarmMember> { new(a.PublicKey, SwarmRole.Coordinator, 10, "A", 1) };
            var owners = new[] { new SwarmOwner(root.PublicKey, "root", 1) };
            ulong seq = 1;
            var verifierA = new RegistryVerifier(crypto, hiveId, root.PublicKey);
            Must(await verifierA.AcceptAsync((await SwarmRegistry.CreateSignedAsync(root, hiveId, seq, members, owners, Array.Empty<SwarmRevocation>())).ToWire()), "A's first registry");

            var sessionUp = new TaskCompletionSource<SwarmSession>(TaskCreationOptions.RunContinuationsAsynchronously);
            // SWARM_BENCH_BEATS: the host's MissedBeatsBeforeClose (default: the library default, 6).
            var beats = int.TryParse(Environment.GetEnvironmentVariable("SWARM_BENCH_BEATS")?.Trim(), out var bb) ? bb : 6;
            Console.WriteLine($"BENCH host MissedBeatsBeforeClose = {beats}");
            await using var ca = new SwarmConnector(crypto, a, verifierA, trackerUrl)
            {
                MissedBeatsBeforeClose = beats,
                OnSession = s => { s.Start(); sessionUp.TrySetResult(s); return Task.CompletedTask; },
            };
            await ca.StartAsync();

            var exe = Environment.ProcessPath!;
            var dir = Path.Combine(Path.GetTempPath(), "swarm-bench-" + Guid.NewGuid().ToString("N")[..8]);
            Directory.CreateDirectory(dir);
            var results = new List<(double ConnectMs, double PeerConnectMs, double DetectMs, string Reason)>();
            try
            {
                for (int r = 0; r < rounds; r++)
                {
                    sessionUp = new TaskCompletionSource<SwarmSession>(TaskCreationOptions.RunContinuationsAsynchronously);
                    var pubFile = Path.Combine(dir, $"peer{r}.pub"); var regFile = Path.Combine(dir, $"peer{r}.reg"); var readyFile = Path.Combine(dir, $"peer{r}.ready");
                    var start = Stopwatch.GetTimestamp();
                    using var peer = Process.Start(new ProcessStartInfo(exe, $"bench-peer \"{trackerUrl}\" \"{pubFile}\" \"{regFile}\" \"{readyFile}\" {Convert.ToHexString(hiveId)} {Convert.ToHexString(root.PublicKey)}")
                    { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true })!;
                    _ = peer.StandardOutput.ReadToEndAsync(); _ = peer.StandardError.ReadToEndAsync();

                    // The peer generates its own key; the owner enrolls it in a new registry, which both sides then hold.
                    var peerPub = await WaitForFileAsync(pubFile, 30000);
                    members.Add(new SwarmMember(peerPub, SwarmRole.Coordinator, 5, $"peer{r}", 1));
                    var reg = await SwarmRegistry.CreateSignedAsync(root, hiveId, ++seq, members, owners, Array.Empty<SwarmRevocation>());
                    Must(await verifierA.AcceptAsync(reg.ToWire()), "A's registry");
                    await File.WriteAllBytesAsync(regFile + ".tmp", reg.ToWire()); File.Move(regFile + ".tmp", regFile);

                    var session = await sessionUp.Task.WaitAsync(TimeSpan.FromSeconds(60));
                    var connectMs = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                    var peerReady = JsonSerializer.Deserialize<double>(await File.ReadAllTextAsync(await WaitForPathAsync(readyFile, 30000)));

                    // Kill: no goodbye, no ABORT. Time until the survivor's session closes.
                    var killedAt = Stopwatch.GetTimestamp();
                    peer.Kill(entireProcessTree: true);
                    var reason = await session.Closed.WaitAsync(TimeSpan.FromSeconds(120));
                    var detectMs = Stopwatch.GetElapsedTime(killedAt).TotalMilliseconds;
                    results.Add((connectMs, peerReady, detectMs, reason.ToString()));
                    Console.WriteLine($"BENCH round {r + 1}/{rounds}: connect {connectMs:F0} ms (peer: connector start to session {peerReady:F0} ms), kill to detected {detectMs:F0} ms ({reason})");
                }
            }
            finally { try { Directory.Delete(dir, true); } catch { } }

            static string Stats(IEnumerable<double> v) { var s = v.OrderBy(x => x).ToArray(); return $"min {s[0]:F0} / median {s[s.Length / 2]:F0} / max {s[^1]:F0} ms"; }
            Console.WriteLine($"BENCH connect (process start to session): {Stats(results.Select(x => x.ConnectMs))}");
            Console.WriteLine($"BENCH peer connector start to session:    {Stats(results.Select(x => x.PeerConnectMs))}");
            Console.WriteLine($"BENCH kill to detected:                   {Stats(results.Select(x => x.DetectMs))}; reasons {string.Join(",", results.Select(x => x.Reason).Distinct())}");
            Console.WriteLine("BENCH-JSON " + JsonSerializer.Serialize(results.Select(x => new { x.ConnectMs, x.PeerConnectMs, x.DetectMs, x.Reason })));
            return 0;
        }

        /// <summary>The peer side: its own key, the owner's registry, a connector; reports when its session is up, then waits to be killed.</summary>
        public static async Task<int> PeerAsync(string trackerUrl, string pubFile, string regFile, string readyFile, string hiveHex, string rootHex)
        {
            var crypto = new DotNetCrypto();
            var key = await SwarmKey.GenerateAsync(crypto);
            await File.WriteAllBytesAsync(pubFile + ".tmp", key.PublicKey); File.Move(pubFile + ".tmp", pubFile);
            var verifier = new RegistryVerifier(crypto, Convert.FromHexString(hiveHex), Convert.FromHexString(rootHex));
            Must(await verifier.AcceptAsync(await WaitForFileAsync(regFile, 30000)), "peer registry");
            var start = Stopwatch.GetTimestamp();
            var up = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var c = new SwarmConnector(crypto, key, verifier, trackerUrl) { OnSession = s => { s.Start(); up.TrySetResult(); return Task.CompletedTask; } };
            await c.StartAsync();
            await up.Task.WaitAsync(TimeSpan.FromSeconds(60));
            await File.WriteAllTextAsync(readyFile + ".tmp", JsonSerializer.Serialize(Stopwatch.GetElapsedTime(start).TotalMilliseconds)); File.Move(readyFile + ".tmp", readyFile);
            await Task.Delay(Timeout.Infinite);
            return 0;
        }

        private static void Must(RegistryDecision d, string what) { if (d != RegistryDecision.Accepted) throw new Exception($"{what}: {d}"); }

        private static async Task<byte[]> WaitForFileAsync(string path, int ms) => await File.ReadAllBytesAsync(await WaitForPathAsync(path, ms));

        private static async Task<string> WaitForPathAsync(string path, int ms)
        {
            var deadline = Environment.TickCount64 + ms;
            while (!File.Exists(path)) { if (Environment.TickCount64 > deadline) throw new TimeoutException(path); await Task.Delay(20); }
            return path;
        }
    }
}
