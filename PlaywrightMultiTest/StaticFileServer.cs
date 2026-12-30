using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Logging;
using System.Net;
using SpawnDev.RTC.Server.Extensions;

namespace PlaywrightMultiTest
{
    public class StaticFileServer
    {
        WebApplication? app;
        Task? runningTask;
        /// <summary>The tracker-gated TURN server next to the tracker (tracker-TURN tests).</summary>
        SIPSorcery.Net.TurnServer? TurnServer;
        string WWWRoot;
        string RequestPath;
        public string Url { get; private set; }
        /// <summary>
        /// SHA-256 of the server's test certificate (hex). Desktop clients pin it (TEST_SERVER_CERT_SHA256) rather than relying
        /// on the machine trusting the certificate; GATEGAMER does not (2026-11-29).
        /// </summary>
        public string CertSha256 { get; }
        /// <summary>Base64 SHA-256 of the test certificate's SubjectPublicKeyInfo, for Chrome's --ignore-certificate-errors-spki-list.</summary>
        public string CertSpkiSha256Base64 { get; }
        string devcertPath;
        string SolutionRoot;
        public StaticFileServer(string wwwroot, string url, string requestPath = "")
        {
            if (string.IsNullOrEmpty(wwwroot))
            {
                throw new ArgumentNullException(nameof(wwwroot));
            }
            if (!Directory.Exists(wwwroot))
            {
                throw new DirectoryNotFoundException(wwwroot);
            }
            WWWRoot = Path.GetFullPath(wwwroot);
            RequestPath = requestPath;
            Url = url;
            devcertPath = Path.GetFullPath("assets/testcert.pfx");
            if (!File.Exists(devcertPath))
                throw new Exception("testcert.pfx not found. Cannot create static server");
            using (var cert = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12FromFile(devcertPath, "unittests"))
            {
                CertSha256 = cert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256);
                CertSpkiSha256Base64 = Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo()));
            }
            SolutionRoot = FindSolutionRoot();
        }

        private static string FindSolutionRoot()
        {
            var dir = AppContext.BaseDirectory;
            for (int i = 0; i < 10; i++)
            {
                if (Directory.GetFiles(dir, "*.slnx").Length > 0 || Directory.GetFiles(dir, "*.sln").Length > 0)
                    return dir;
                var parent = Directory.GetParent(dir);
                if (parent == null) break;
                dir = parent.FullName;
            }
            return AppContext.BaseDirectory;
        }
        /// <summary>Set by Bench.HiddenTabTimers: device public key hex in, enrollment JSON out (tracker, hive, root, registry).</summary>
        public Func<string, Task<string>>? BenchEnroll { get; set; }
        public bool Running => runningTask?.IsCompleted == false;
        public void Start()
        {
            runningTask ??= StartAsync();
        }
        private async Task StartAsync()
        {
            try
            {
                var builder = WebApplication.CreateBuilder();
                var port = new Uri(Url).Port;

                // This wipes out Console, Debug, and any other default providers
                builder.Logging.ClearProviders();

                // Configure static file serving
                builder.WebHost.UseKestrel();
                builder.WebHost.ConfigureKestrel(serverOptions =>
                {
                    serverOptions.Listen(IPAddress.Loopback, port, listenOptions =>
                    {
                        listenOptions.UseHttps(devcertPath, "unittests");
                    });
                });
                // Use the current directory as the web root
                builder.Environment.WebRootPath = WWWRoot;
                builder.WebHost.UseUrls(Url);

                app = builder.Build();

                // WebTorrent-protocol tracker for the SwarmConnector tests (SpawnDev.RTC.Server).
                app.UseWebSockets();
                // Re-announce every 5 s (production default 30 s) so Connector_LongLivedSession spans several re-announces quickly.
                // It also issues TURN credentials (as the SpawnDev hub does) for the tracker-TURN tests: a TURN server on loopback whose
                // RELAYED address is 203.0.113.1 (TEST-NET-3, unreachable from this machine), gated on this tracker's announces, so
                // relay-only peers connect only through it (SIPSorcery 10.0.17 delivers between its own allocations internally).
                // Tests that never ask for credentials are unaffected.
                const string turnSecret = "swarm-pmt-turn-secret-32-bytes-padded!!";
                const string turnRealm = "swarm-pmt";
                int turnPort;
                using (var probe = new System.Net.Sockets.UdpClient(new IPEndPoint(IPAddress.Loopback, 0))) turnPort = ((IPEndPoint)probe.Client.LocalEndPoint!).Port;
                var tracker = app.UseRtcSignaling("/announce", new SpawnDev.RTC.Server.TrackerServerOptions
                {
                    AnnounceIntervalSeconds = 5,
                    TurnCredentials = SpawnDev.RTC.Server.EphemeralTurnCredentials.Issuer(turnSecret, new[] { $"turn:127.0.0.1:{turnPort}?transport=udp" }, TimeSpan.FromMinutes(10)),
                });
                TurnServer = new SIPSorcery.Net.TurnServer(new SIPSorcery.Net.TurnServerConfig
                {
                    ListenAddress = IPAddress.Loopback, Port = turnPort, EnableUdp = true, EnableTcp = false,
                    RelayAddress = IPAddress.Parse("203.0.113.1"), Realm = turnRealm,
                    ResolveHmacKey = SpawnDev.RTC.Server.EphemeralTurnCredentials.TrackerGatedResolver(turnSecret, turnRealm, tracker),
                });
                TurnServer.Start();
                // A second tracker that offers no TURN (UseTrackerTurn must warn and connect without it).
                app.UseRtcSignaling("/announce-noturn", new SpawnDev.RTC.Server.TrackerServerOptions { AnnounceIntervalSeconds = 5 });
                // A third one whose regular announces are too far apart to help a test (a lost session has to come back without them).
                app.UseRtcSignaling("/announce-slow", new SpawnDev.RTC.Server.TrackerServerOptions { AnnounceIntervalSeconds = 600 });

                // A fourth one that a test can send away for a while, as a hub that restarts: a socket to /tracker-away?id=..&ms=.. ends the connections made with
                // /announce-away?id=.. and refuses new ones until then.
                var away = new System.Collections.Concurrent.ConcurrentDictionary<string, long>();
                var there = new System.Collections.Concurrent.ConcurrentDictionary<HttpContext, string>();
                app.Use(async (ctx, next) =>
                {
                    var id = ctx.Request.Query["id"].ToString();
                    if (ctx.Request.Path == "/tracker-away")
                    {
                        away[id] = Environment.TickCount64 + int.Parse(ctx.Request.Query["ms"].ToString());
                        foreach (var (other, of) in there) if (of == id) other.Abort();
                        using var ws = await ctx.WebSockets.AcceptWebSocketAsync();
                        // Until the test lets go: a connection that ends right after it opened is a failed one in Firefox (2026-12-30, on a Mac).
                        using var limit = new CancellationTokenSource(5000);
                        try { await ws.ReceiveAsync(new byte[1], limit.Token); } catch { }
                        return;
                    }
                    if (ctx.Request.Path != "/announce-away") { await next(); return; }
                    there[ctx] = id;
                    try
                    {
                        if (away.TryGetValue(id, out var until) && Environment.TickCount64 < until) { ctx.Abort(); return; }
                        await next();
                    }
                    finally { there.TryRemove(ctx, out _); }
                });
                app.UseRtcSignaling("/announce-away", new SpawnDev.RTC.Server.TrackerServerOptions { AnnounceIntervalSeconds = 600 });

                // Bench.HiddenTabTimers: the bench page posts its device public key (hex) and gets back what it needs to join.
                // 404 unless a bench has set BenchEnroll.
                app.MapPost("/bench/enroll", async (HttpContext ctx) =>
                {
                    if (BenchEnroll == null) return Results.NotFound();
                    using var reader = new StreamReader(ctx.Request.Body);
                    return Results.Text(await BenchEnroll((await reader.ReadToEndAsync()).Trim()), "application/json");
                });

                // (optional) add headers that enables: window.crossOriginIsolated == true
                app.Use(async (context, next) =>
                {
                    context.Response.Headers["Cross-Origin-Embedder-Policy"] = "credentialless";
                    context.Response.Headers["Cross-Origin-Opener-Policy"] = "same-origin";
                    // The browser runs on a PERSISTENT profile and a republish leaves the previous
                    // fingerprinted _framework/*.wasm files on disk. Without this, a cached dotnet.js from
                    // an earlier run can boot the OLD assemblies: 2026-11-29 a red check that swapped the
                    // browser's DTLS fingerprints still passed because the page ran the pre-edit build.
                    context.Response.Headers["Cache-Control"] = "no-store";
                    await next();
                });

                // Filesystem API: read/write files relative to solution root.
                // Blazor WASM apps running in PlaywrightMultiTest can use this to
                // write debug dumps, log files, and test artifacts to disk.
                app.Use(async (context, next) =>
                {
                    if (context.Request.Path.StartsWithSegments("/_fs", out var remaining) && remaining.HasValue)
                    {
                        var relativePath = remaining.Value.TrimStart('/');
                        if (string.IsNullOrEmpty(relativePath))
                        {
                            context.Response.StatusCode = 400;
                            await context.Response.WriteAsync("Path required");
                            return;
                        }
                        var fullPath = Path.GetFullPath(Path.Combine(SolutionRoot, relativePath));
                        if (!fullPath.StartsWith(SolutionRoot, StringComparison.OrdinalIgnoreCase))
                        {
                            context.Response.StatusCode = 403;
                            await context.Response.WriteAsync("Path outside solution root");
                            return;
                        }
                        if (context.Request.Method == "GET")
                        {
                            if (!File.Exists(fullPath))
                            {
                                context.Response.StatusCode = 404;
                                await context.Response.WriteAsync("Not found");
                                return;
                            }
                            context.Response.ContentType = "application/octet-stream";
                            await context.Response.SendFileAsync(fullPath);
                        }
                        else if (context.Request.Method == "PUT")
                        {
                            var dir = Path.GetDirectoryName(fullPath);
                            if (dir != null) Directory.CreateDirectory(dir);
                            using var fs = new FileStream(fullPath, FileMode.Create);
                            await context.Request.Body.CopyToAsync(fs);
                            await context.Response.WriteAsync("OK");
                        }
                        else if (context.Request.Method == "POST")
                        {
                            var dir = Path.GetDirectoryName(fullPath);
                            if (dir != null) Directory.CreateDirectory(dir);
                            using var fs = new FileStream(fullPath, FileMode.Append);
                            await context.Request.Body.CopyToAsync(fs);
                            await context.Response.WriteAsync("OK");
                        }
                        else
                        {
                            context.Response.StatusCode = 405;
                            await context.Response.WriteAsync("Method not allowed");
                        }
                        return;
                    }
                    await next();
                });

                // enable 404 fallback to default root
                app.UseStatusCodePagesWithReExecute(string.IsNullOrEmpty(RequestPath) ? "/" : RequestPath);

                // enable index.html fallback
                app.UseDefaultFiles(new DefaultFilesOptions
                {
                    FileProvider = new PhysicalFileProvider(WWWRoot),
                    RequestPath = RequestPath
                });
                // enable unknown file types (required)
                app.UseFileServer(new FileServerOptions
                {
                    FileProvider = new PhysicalFileProvider(WWWRoot),
                    RequestPath = RequestPath,
                    EnableDirectoryBrowsing = false, // Optional: allows browsing directory listings
                    StaticFileOptions = {
                        ServeUnknownFileTypes = true, // Crucial: serves all file types, even those without known MIME types
                        DefaultContentType = "application/octet-stream" // Optional: default MIME type for unknown files
                    }
                });
                // start hosting
                await app.RunAsync();
            }
            finally
            {
                app = null;
                runningTask = null;
            }
        }
        public async Task Stop()
        {
            try { TurnServer?.Stop(); TurnServer?.Dispose(); } catch { }
            TurnServer = null;
            if (app == null || runningTask == null) return;
            try
            {
                await app.StopAsync();
            }
            catch { }
            await app.DisposeAsync();
            if (runningTask != null)
            {
                try
                {
                    await runningTask;
                }
                catch { }
            }
        }

    }
}
