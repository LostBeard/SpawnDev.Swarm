using System.Diagnostics;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using SpawnDev.SpawnJS.Cryptography;
using SpawnDev.Swarm.Coordination;
using SpawnDev.Swarm.Identity;
using SpawnDev.Swarm.Registry;
using SpawnDev.Swarm.Transport;

namespace PlaywrightMultiTest
{
    /// <summary>
    /// Bench.HiddenTabTimers (PMT_BENCH=1 only; PLAN-Swarm open item 3, Data 2026-11-29): does a BACKGROUND Chrome tab with a live
    /// Swarm/RTC session keep its 1 s timers (the lease renewal and session heartbeat kind) firing? The tab (Swarm.Demo
    /// /bench-hidden) sends a tick every second; this process is the desktop end of the session and records when ticks arrive,
    /// and whether the session closes PeerUnresponsive because the tab's heartbeats starve.
    /// <para>NOT Playwright: a Playwright-controlled page stayed document.visibilityState 'visible' behind another window, when
    /// minimized, and with focus emulation turned off (three attempts, 2026-11-29; the visibility guard below refused each). The
    /// bench launches installed Chrome itself, with a temp profile and a DevTools port and no automation flags, hides the tab the
    /// way a user does (a new tab in front), and checks visibility over raw CDP before trusting any number.</para>
    /// </summary>
    internal static class HiddenTabBench
    {
        private const int DevToolsPort = 9333;

        public static async Task RunAsync(TestableBlazorWasm blazor, TimeSpan visible, TimeSpan hidden, TimeSpan visibleAgain)
        {
            var server = blazor.Server!;
            var baseUrl = server.Url.TrimEnd('/');
            var trackerUrl = baseUrl.Replace("https://", "wss://") + "/announce";
            var crypto = new DotNetCrypto();
            var root = await SwarmKey.GenerateAsync(crypto);
            var hiveId = await SwarmKey.HiveIdAsync(crypto, root.PublicKey);
            var desk = await SwarmKey.GenerateAsync(crypto);
            var verifier = new RegistryVerifier(crypto, hiveId, root.PublicKey);

            // The page enrolls itself: it posts its device key; the owner signs a registry with both members.
            server.BenchEnroll = async pubHex =>
            {
                var reg = await SwarmRegistry.CreateSignedAsync(root, hiveId, 1,
                    new[] { new SwarmMember(desk.PublicKey, SwarmRole.Coordinator, 5, "desktop", 1), new SwarmMember(Convert.FromHexString(pubHex), SwarmRole.Coordinator, 10, "tab", 1) },
                    new[] { new SwarmOwner(root.PublicKey, "root", 1) }, Array.Empty<SwarmRevocation>());
                if (await verifier.AcceptAsync(reg.ToWire()) != RegistryDecision.Accepted) throw new Exception("desktop registry");
                return JsonSerializer.Serialize(new { Tracker = trackerUrl, Hive = Convert.ToHexString(hiveId), Root = Convert.ToHexString(root.PublicKey), Registry = Convert.ToBase64String(reg.ToWire()) });
            };

            var clock = Stopwatch.StartNew();
            var arrivals = new List<(double At, uint Seq, string Phase)>();
            // Ticks driven by a dedicated Worker's setInterval in the tab (Data's idea: Worker timers may escape page throttling).
            var workerTicks = new List<(double At, uint Seq, string Phase)>();
            string? visibleAgainState = null;
            // Ping-pong: the desktop pings every second; the tab answers from its message handler (a network event, not a timer).
            var pingSent = new Dictionary<uint, double>();
            var pongs = new List<(double At, double RttMs, string Phase)>();
            string phase = "visible";
            double? closedAt = null; string? closedReason = null;
            var sessionUp = new TaskCompletionSource<SwarmSession>(TaskCreationOptions.RunContinuationsAsynchronously);
            // Lease (PLAN-Swarm open item 3): the TAB ranks first (priority 10) and holds an L = 6 s lease, renewing every 2 s from
            // its tick loop; this desktop coordinator (rank 1) samples how much of the lease is left and records any change of
            // coordinator (a lapse lets the desktop claim 3 s after expiry).
            using var coord = new SwarmCoordinator(crypto, desk, verifier, TimeSpan.FromSeconds(6));
            var leaseChanges = new List<string>();
            coord.OnChanged += c => { lock (leaseChanges) leaseChanges.Add($"{clock.Elapsed.TotalSeconds:F1}s {phase} term {c.Term} {(c.Coordinator == null ? "none" : c.IsLocal ? "desktop" : "tab")}"); };
            var renewals = new List<(double At, double GapMs, double MinLeftMs, string Phase)>();
            var lapsedSamples = new Dictionary<string, int>();
            var pin = server.CertSha256;
            await using var connector = new SwarmConnector(crypto, desk, verifier, trackerUrl)
            {
                ConfigureSocket = o => o.RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                    errors == System.Net.Security.SslPolicyErrors.None || string.Equals(cert?.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256), pin, StringComparison.OrdinalIgnoreCase),
                OnSession = s =>
                {
                    s.Register(0x300, SwarmRole.Worker, m => { lock (arrivals) arrivals.Add((clock.Elapsed.TotalMilliseconds, BitConverter.ToUInt32(m.Payload, 0), phase)); return Task.CompletedTask; });
                    s.Register(0x303, SwarmRole.Worker, m => { lock (workerTicks) workerTicks.Add((clock.Elapsed.TotalMilliseconds, BitConverter.ToUInt32(m.Payload, 0), phase)); return Task.CompletedTask; });
                    s.Register(0x302, SwarmRole.Worker, m =>
                    {
                        var now = clock.Elapsed.TotalMilliseconds; var seq = BitConverter.ToUInt32(m.Payload, 0);
                        lock (pongs) if (pingSent.Remove(seq, out var sent)) pongs.Add((now, now - sent, phase));
                        return Task.CompletedTask;
                    });
                    coord.Attach(s); // before Start, as the coordinator tests do
                    s.Start();
                    coord.Start();
                    _ = s.Closed.ContinueWith(t => { closedAt = clock.Elapsed.TotalMilliseconds; closedReason = $"{t.Result} {s.CloseDetail}"; });
                    sessionUp.TrySetResult(s);
                    return Task.CompletedTask;
                },
            };
            await connector.StartAsync();

            var chromePath = new[] { @"C:\Program Files\Google\Chrome\Application\chrome.exe", @"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe" }.FirstOrDefault(File.Exists)
                ?? throw new Exception("installed Chrome not found");
            var profile = Path.Combine(Path.GetTempPath(), "swarm-hidden-bench-" + Guid.NewGuid().ToString("N")[..8]);
            using var chrome = Process.Start(new ProcessStartInfo(chromePath,
                $"--remote-debugging-port={DevToolsPort} --user-data-dir=\"{profile}\" --no-first-run --no-default-browser-check " +
                $"--ignore-certificate-errors-spki-list={server.CertSpkiSha256Base64} {baseUrl}/bench-hidden") { UseShellExecute = false })!;
            using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{DevToolsPort}/") };
            try
            {
                var session = await sessionUp.Task.WaitAsync(TimeSpan.FromSeconds(120));
                using var stopPings = new CancellationTokenSource();
                _ = Task.Run(async () =>
                {
                    uint seq = 0;
                    while (!stopPings.IsCancellationRequested && !session.Closed.IsCompleted)
                    {
                        try { await Task.Delay(1000, stopPings.Token); } catch (OperationCanceledException) { return; }
                        var n = ++seq;
                        lock (pongs) pingSent[n] = clock.Elapsed.TotalMilliseconds;
                        var sendStart = clock.Elapsed.TotalMilliseconds;
                        // Diagnose the first run, where the pinger stopped after ~27 pings with one ping sent and never
                        // answered: log ANY exception (a non-InvalidOperation one would fault this task silently) and slow sends.
                        var send = session.SendAsync(0x301, BitConverter.GetBytes(n));
                        while (await Task.WhenAny(send, Task.Delay(2000)) != send)
                            ProjectRunner.LogStatus($"[Bench.HiddenTab] ping {n} SendAsync still pending after {clock.Elapsed.TotalMilliseconds - sendStart:0} ms (session closed: {session.Closed.IsCompleted})");
                        try { await send; }
                        catch (Exception ex) { ProjectRunner.LogStatus($"[Bench.HiddenTab] pinger stopped at ping {n}: {ex.GetType().Name}: {ex.Message}"); return; }
                    }
                });
                // Sample the lease every 50 ms: a jump up in what is left is a renewal arriving; the lowest value before it is
                // the margin that renewal had; a value at or below zero is a lapse.
                _ = Task.Run(async () =>
                {
                    double? prevLeft = null, lastRenewAt = null; double minLeft = double.MaxValue;
                    while (!stopPings.IsCancellationRequested)
                    {
                        try { await Task.Delay(50, stopPings.Token); } catch (OperationCanceledException) { return; }
                        var left = coord.LeaseRemaining?.TotalMilliseconds;
                        var now = clock.Elapsed.TotalMilliseconds; var ph = phase;
                        if (left is double l)
                        {
                            if (l <= 0) lock (lapsedSamples) lapsedSamples[ph] = lapsedSamples.GetValueOrDefault(ph) + 1;
                            if (prevLeft is double p && l > p + 500)
                            {
                                if (lastRenewAt is double r) lock (renewals) renewals.Add((now, now - r, minLeft, ph));
                                lastRenewAt = now; minLeft = double.MaxValue;
                            }
                            minLeft = Math.Min(minLeft, l);
                        }
                        prevLeft = left;
                    }
                });
                var bench = await FindTargetAsync(http, "bench-hidden");
                ProjectRunner.LogStatus($"[Bench.HiddenTab] session up (plain Chrome pid {chrome.Id}); visible {visible.TotalSeconds:0} s, background {hidden.TotalSeconds:0} s, visible {visibleAgain.TotalSeconds:0} s");
                var v0 = await VisibilityAsync(bench.Ws);
                if (v0 != "visible") throw new Exception($"the bench tab starts '{v0}', expected visible");

                await Task.Delay(visible);
                // Background it the way a user does: a new tab in front of it.
                phase = "hidden";
                var newTab = await http.SendAsync(new HttpRequestMessage(HttpMethod.Put, "json/new?about:blank"));
                newTab.EnsureSuccessStatusCode();
                string blankId;
                using (var nt = JsonDocument.Parse(await newTab.Content.ReadAsStringAsync())) blankId = nt.RootElement.GetProperty("id").GetString()!;
                await Task.Delay(1000);
                var v1 = await VisibilityAsync(bench.Ws);
                if (v1 != "hidden") throw new Exception($"the bench tab is '{v1}' behind a new tab, not hidden: the measurement would be invalid");
                ProjectRunner.LogStatus("[Bench.HiddenTab] background tab confirmed (document.visibilityState == hidden)");
                await Task.Delay(hidden);
                var v2 = await VisibilityAsync(bench.Ws);
                if (v2 != "hidden") throw new Exception($"the bench tab became '{v2}' during the background phase: the measurement is invalid");

                // Visible again: json/activate alone left the page 'hidden' (2026-11-29 run), so close the tab in front, then
                // activate the bench tab, and record what the page reports (the phase is only valid when it says 'visible').
                phase = "visible-again";
                (await http.GetAsync($"json/close/{blankId}")).EnsureSuccessStatusCode();
                (await http.GetAsync($"json/activate/{bench.Id}")).EnsureSuccessStatusCode();
                // Closing the front tab left the page hidden in one of two runs (2026-11-30): bring it to the front over CDP too.
                await CdpAsync(bench.Ws, "Page.bringToFront");
                await Task.Delay(1000);
                visibleAgainState = await VisibilityAsync(bench.Ws);
                ProjectRunner.LogStatus($"[Bench.HiddenTab] after closing the front tab: {visibleAgainState}");
                await Task.Delay(visibleAgain);
                stopPings.Cancel();
            }
            finally
            {
                // Only this Chrome's own tree (its own profile), by PID: never by image name.
                try { if (!chrome.HasExited) chrome.Kill(entireProcessTree: true); } catch { }
                server.BenchEnroll = null;
                try { await Task.Delay(1000); Directory.Delete(profile, true); } catch { }
            }

            // Report: per phase and per minute of the background phase, the largest gap between consecutive ticks.
            List<(double At, uint Seq, string Phase)> a;
            lock (arrivals) a = arrivals.ToList();
            var gaps = a.Zip(a.Skip(1), (x, y) => (Gap: y.At - x.At, y.Phase, y.At)).ToList();
            var hiddenStart = a.FirstOrDefault(x => x.Phase == "hidden").At;
            List<(double At, double RttMs, string Phase)> pp; int pingSentCount;
            lock (pongs) { pp = pongs.ToList(); pingSentCount = pingSent.Count; }
            object PongSumm(string ph, Func<(double At, double RttMs, string Phase), double> f) => Summ(pp.Where(x => x.Phase == ph).Select(f));
            IEnumerable<double> PongGaps(string ph) { var x = pp.Where(y => y.Phase == ph).ToList(); return x.Zip(x.Skip(1), (u, v) => v.At - u.At); }
            List<(double At, double GapMs, double MinLeftMs, string Phase)> rn; lock (renewals) rn = renewals.ToList();
            List<string> lc; lock (leaseChanges) lc = leaseChanges.ToList();
            List<(double At, uint Seq, string Phase)> w;
            lock (workerTicks) w = workerTicks.ToList();
            var wg = w.Zip(w.Skip(1), (x, y) => (Gap: y.At - x.At, y.Phase, y.At)).ToList();
            var wgHidden = wg.Where(g => g.Phase == "hidden").ToList();
            IEnumerable<double> WorkerGaps(string ph) => wg.Where(g => g.Phase == ph).Select(g => g.Gap);
            object Summ(IEnumerable<double> g) { var s = g.OrderBy(x => x).ToArray(); return s.Length == 0 ? new { n = 0 } : new { n = s.Length, median = Math.Round(s[s.Length / 2]), p95 = Math.Round(s[Math.Min(s.Length - 1, (int)(s.Length * 0.95))]), max = Math.Round(s[^1]) }; }
            var report = new
            {
                visible = Summ(gaps.Where(g => g.Phase == "visible").Select(g => g.Gap)),
                hidden = Summ(gaps.Where(g => g.Phase == "hidden").Select(g => g.Gap)),
                hiddenByMinute = gaps.Where(g => g.Phase == "hidden").GroupBy(g => (int)((g.At - hiddenStart) / 60000)).OrderBy(g => g.Key)
                    .Select(g => new { minute = g.Key, ticks = g.Count(), maxGapMs = Math.Round(g.Max(x => x.Gap)) }).ToList(),
                visibleAgain = Summ(gaps.Where(g => g.Phase == "visible-again").Select(g => g.Gap)),
                ticks = a.Count,
                leaseRenewalGapVisible = Summ(rn.Where(x => x.Phase == "visible").Select(x => x.GapMs)),
                leaseRenewalGapHidden = Summ(rn.Where(x => x.Phase == "hidden").Select(x => x.GapMs)),
                leaseRenewalGapVisibleAgain = Summ(rn.Where(x => x.Phase == "visible-again").Select(x => x.GapMs)),
                leaseMinLeftHiddenMs = rn.Where(x => x.Phase == "hidden").Select(x => Math.Round(x.MinLeftMs)).DefaultIfEmpty(double.NaN).Min(),
                leaseLapsedSamples = lapsedSamples,
                leaseChanges = lc,
                workerVisible = Summ(WorkerGaps("visible")),
                workerHidden = Summ(WorkerGaps("hidden")),
                workerHiddenByMinute = wgHidden.GroupBy(g => (int)((g.At - hiddenStart) / 60000)).OrderBy(g => g.Key)
                    .Select(g => new { minute = g.Key, ticks = g.Count(), maxGapMs = Math.Round(g.Max(x => x.Gap)) }).ToList(),
                workerVisibleAgain = Summ(WorkerGaps("visible-again")),
                workerTicks = w.Count,
                visibleAgainState,
                pongRttVisible = PongSumm("visible", p => p.RttMs),
                pongRttHidden = PongSumm("hidden", p => p.RttMs),
                pongGapHidden = Summ(PongGaps("hidden")),
                pongGapVisibleAgain = Summ(PongGaps("visible-again")),
                pingsUnanswered = pingSentCount,
                sessionClosedAtMs = closedAt,
                sessionClosedReason = closedReason,
            };
            var json = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
            ProjectRunner.LogStatus("[Bench.HiddenTab] " + json);
            await File.WriteAllTextAsync(Path.Combine(Environment.GetEnvironmentVariable("PMT_BENCH_OUT")?.Trim() ?? Path.GetTempPath(), "hidden-tab-bench.json"), json);
        }

        private static async Task<(string Id, string Ws)> FindTargetAsync(HttpClient http, string urlPart)
        {
            var deadline = DateTime.UtcNow.AddSeconds(30);
            while (true)
            {
                try
                {
                    using var doc = JsonDocument.Parse(await http.GetStringAsync("json"));
                    foreach (var t in doc.RootElement.EnumerateArray())
                        if (t.GetProperty("type").GetString() == "page" && t.GetProperty("url").GetString()!.Contains(urlPart))
                            return (t.GetProperty("id").GetString()!, t.GetProperty("webSocketDebuggerUrl").GetString()!);
                }
                catch (HttpRequestException) { }
                if (DateTime.UtcNow > deadline) throw new Exception($"no DevTools target with '{urlPart}'");
                await Task.Delay(250);
            }
        }

        // One CDP command on a short connection, closed again.
        private static async Task CdpAsync(string wsUrl, string method)
        {
            using var ws = new ClientWebSocket();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await ws.ConnectAsync(new Uri(wsUrl), cts.Token);
            await ws.SendAsync(Encoding.UTF8.GetBytes("{\"id\":1,\"method\":\"" + method + "\"}"), WebSocketMessageType.Text, true, cts.Token);
            var buf = new byte[64 * 1024];
            while (true)
            {
                var ms = new MemoryStream();
                WebSocketReceiveResult r;
                do { r = await ws.ReceiveAsync(buf, cts.Token); ms.Write(buf, 0, r.Count); } while (!r.EndOfMessage);
                using var doc = JsonDocument.Parse(ms.ToArray());
                if (doc.RootElement.TryGetProperty("id", out var id) && id.GetInt32() == 1)
                {
                    try { await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None); } catch { }
                    return;
                }
            }
        }

        // One short CDP connection per check, closed again, so DevTools is not attached during the measurement.
        private static async Task<string> VisibilityAsync(string wsUrl)
        {
            using var ws = new ClientWebSocket();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await ws.ConnectAsync(new Uri(wsUrl), cts.Token);
            var req = Encoding.UTF8.GetBytes("{\"id\":1,\"method\":\"Runtime.evaluate\",\"params\":{\"expression\":\"document.visibilityState\",\"returnByValue\":true}}");
            await ws.SendAsync(req, WebSocketMessageType.Text, true, cts.Token);
            var buf = new byte[64 * 1024];
            while (true)
            {
                var ms = new MemoryStream();
                WebSocketReceiveResult r;
                do { r = await ws.ReceiveAsync(buf, cts.Token); ms.Write(buf, 0, r.Count); } while (!r.EndOfMessage);
                using var doc = JsonDocument.Parse(ms.ToArray());
                if (doc.RootElement.TryGetProperty("id", out var id) && id.GetInt32() == 1)
                {
                    var value = doc.RootElement.GetProperty("result").GetProperty("result").GetProperty("value").GetString()!;
                    try { await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None); } catch { }
                    return value;
                }
            }
        }
    }
}
