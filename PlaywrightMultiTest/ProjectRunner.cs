using Microsoft.Playwright;
using SpawnDev.UnitTesting;
using System.Diagnostics;
using System.Text.Json;

namespace PlaywrightMultiTest
{
    public class ProjectRunner
    {
        // PMT_SKIP_BROWSER=1: the static server (and its test tracker) started without the browser lane.
        private StaticFileServer? _serverOnly;

        public static ProjectRunner Instance => GetRunner().GetAwaiter().GetResult()!;
        private static Task<ProjectRunner>? _projectRunner;
        public List<TestableProject> TestableProjects { get; } = new List<TestableProject>();

        /// <summary>
        /// Returns an initialized ProjectRunner singleton
        /// </summary>
        /// <returns></returns>
        static Task<ProjectRunner> GetRunner() => _projectRunner ??= new Func<Task<ProjectRunner>>(async () =>
        {
            var ret = new ProjectRunner();
            await ret.Init().ConfigureAwait(false);
            return ret;
        })();

        /// <summary>
        /// Private consturoctor to prevent external instantiation. The runner should only be created through the GetRunner property which ensures proper initialization.
        /// </summary>
        private ProjectRunner() { }

        /// <summary>
        /// The run's filter (PMT_FILTER, then the older PLAYWRIGHT_TEST_FILTER, then --filter), or null to run everything.
        /// </summary>
        private static string? _filter;

        /// <summary>Tests the filter selected, not counting the "Build X" entries. Zero with a filter set fails the run.</summary>
        private static int _filterSelected;

        /// <summary>
        /// Matches a filter against a test. The filter is a comma-separated list; a test matches when any
        /// entry is a SUBSTRING of its Name, TestTypeName or TestMethodName (a trailing * is accepted and
        /// ignored, so the old "RoomKey_*" form still works). Substring, as in the ILGPU / ML / WebTorrent
        /// harnesses: 2026-11-29 `PLAYWRIGHT_TEST_FILTER=DtlsFingerprints` matched nothing by exact name here
        /// while the Signaling tests, which were never filtered, ran anyway.
        /// </summary>
        private static bool FilterMatches(string filter, ProjectTest test)
        {
            foreach (var raw in filter.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var entry = raw.TrimEnd('*');
                if (entry.Length == 0) continue;
                if (test.Name?.Contains(entry, StringComparison.Ordinal) == true) return true;
                if (test.TestTypeName?.Contains(entry, StringComparison.Ordinal) == true) return true;
                if (test.TestMethodName?.Contains(entry, StringComparison.Ordinal) == true) return true;
            }
            return false;
        }

        private static async Task<int> RunDotnetAsync(string args, string workingDir, int timeoutMs = 300000)
        {
            LogStatus($"RunDotnetAsync: dotnet {args.Split(' ')[0]} (timeout={timeoutMs/1000}s)");
            var startInfo = new ProcessStartInfo("dotnet", args)
            {
                WorkingDirectory = workingDir,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = new Process();
            p.StartInfo = startInfo;
            p.EnableRaisingEvents = true;

            // Use event-based async reads to avoid pipe buffer deadlocks
            var errors = new System.Collections.Concurrent.ConcurrentDictionary<string, byte>(); // MSBuild prints each error twice
            void Read(object _, DataReceivedEventArgs e) { if (e.Data?.Contains(": error ") == true) errors.TryAdd(e.Data.Trim(), 0); }
            p.OutputDataReceived += Read;
            p.ErrorDataReceived += Read;

            var exitTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            p.Exited += (_, _) => exitTcs.TrySetResult(true);

            p.Start();
            LogStatus($"RunDotnetAsync: started PID={p.Id}");
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();

            // Wait for exit or timeout
            using var cts = new CancellationTokenSource(timeoutMs);
            using var reg = cts.Token.Register(() => exitTcs.TrySetResult(false));
            var exited = await exitTcs.Task.ConfigureAwait(false);

            if (exited)
            {
                // WaitForExit() with no args can hang if child processes still hold
                // redirected stream handles. Use a short timed wait instead.
                p.WaitForExit(5000);
                LogStatus($"RunDotnetAsync: done PID={p.Id} exit={p.ExitCode}");
                if (p.ExitCode != 0) foreach (var e in errors.Keys.Order().Take(20)) LogStatus(e);
                return p.ExitCode;
            }
            else
            {
                LogStatus($"RunDotnetAsync: TIMEOUT after {timeoutMs / 1000}s, killing PID={p.Id}...");
                try { p.Kill(entireProcessTree: true); } catch { }
                return -1;
            }
        }
        /// <summary>
        /// Async initialization method for the ProjectRunner. This is where you can perform any setup that needs to happen before tests are enumerated, such as reading configuration files, setting up logging, etc.
        /// </summary>
        /// <returns></returns>
        // Status file for diagnosing startup hangs
        private static readonly string StatusFile = Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "init_status.log");
        internal static void LogStatus(string msg)
        {
            var tid = Environment.CurrentManagedThreadId;
            var isPool = Thread.CurrentThread.IsThreadPoolThread;
            var line = $"[{DateTime.Now:HH:mm:ss.fff}] [T{tid}{(isPool ? ",pool" : "")}] {msg}";
            Console.Error.WriteLine($"[PlaywrightMultiTest] {msg}");
            try { File.AppendAllText(StatusFile, line + "\n"); } catch { }
        }

        private async Task Init()
        {
            try { File.WriteAllText(StatusFile, ""); } catch { } // clear
            LogStatus("Init() started");

            string[] args = Environment.GetCommandLineArgs();
            // Support both --filter=VALUE and --filter VALUE formats.
            // dotnet test swallows --filter before it reaches us, so also honor
            // PLAYWRIGHT_TEST_FILTER env var as the reliable way to pass a filter
            // through the dotnet test harness.
            var filter = args.LastOrDefault(o => o.StartsWith("--filter="))?.Substring(9);
            if (filter == null)
            {
                for (int i = 0; i < args.Length - 1; i++)
                {
                    if (args[i] == "--filter")
                    {
                        filter = args[i + 1];
                        break;
                    }
                }
            }
            if (string.IsNullOrEmpty(filter))
            {
                var envFilter = Environment.GetEnvironmentVariable("PMT_FILTER");
                if (string.IsNullOrEmpty(envFilter)) envFilter = Environment.GetEnvironmentVariable("PLAYWRIGHT_TEST_FILTER");
                if (!string.IsNullOrEmpty(envFilter)) filter = envFilter;
            }
            if (string.IsNullOrEmpty(filter)) filter = null;
            _filter = filter;
            LogStatus($"Filter: {(filter ?? "(none - run all)")}");


            LogStatus("Discovering projects...");
            var projects = ProjectDiscovery.GetWorkspaceRoot();
            LogStatus($"Found {projects.Count()} projects");
            // add tests to _tests list based on the projects found. You can use the ProjectDetails to determine what kind of project it is and how to get the tests from it. For example, if it's a Blazor WASM project, you might want to start a Playwright instance and navigate to the app to get the tests. If it's a console app, you might want to run the exe with a specific argument to get the tests.
            // PMT_SKIP_BROWSER=1: skip the browser lane (no WASM publish, no Chrome) for desktop-only scoped runs while another agent holds
            // the GPU / browser. The static server still starts: the test tracker lives in it and desktop tests reach it via TEST_SERVER_URL.
            bool skipBrowser = Environment.GetEnvironmentVariable("PMT_SKIP_BROWSER") == "1";
            if (skipBrowser) LogStatus("PMT_SKIP_BROWSER=1: browser lane skipped (no WASM publish, no Chrome).");
            foreach (var project in projects)
            {
                if (project.AppProjectType == ProjectType.BlazorWasm && skipBrowser)
                {
                    var root = Directory.Exists(project.WwwRoot) ? project.WwwRoot
                        : Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "pmt-swarm-empty-wwwroot")).FullName;
                    var serverUrl = "https://localhost:5585/";
                    _serverOnly = new StaticFileServer(root, serverUrl);
                    _serverOnly.Start();
                    Environment.SetEnvironmentVariable("TEST_SERVER_URL", serverUrl);
                    Environment.SetEnvironmentVariable("TEST_SERVER_CERT_SHA256", _serverOnly.CertSha256);
                    LogStatus($"Skipping {project.Name} (PMT_SKIP_BROWSER=1); its server and tracker run at {serverUrl}.");
                    continue;
                }
                if (project.AppProjectType == ProjectType.BlazorWasm)
                {
                    var testableProject = new TestableBlazorWasm
                    {
                        ProjectDetails = project,
                    };
                    TestableProjects.Add(testableProject);

                    var buildTest = new ProjectTest(testableProject, $"Build {project.Name}");
                    testableProject.Tests.Add(buildTest);

                    var indexPath = Path.Combine(testableProject.ProjectDetails.WwwRoot, "index.html");

                    // build a publish version of the app for testing
                    LogStatus($"Publishing {project.Name}...");
                    var pubResult = await RunDotnetAsync($"publish \"{project.CsprojPath}\" -c Release", project.Directory).ConfigureAwait(false);
                    LogStatus($"Publish {project.Name}: exit={pubResult}");
                    if (pubResult != 0 || !File.Exists(indexPath))
                    {
                        // build failed
                        buildTest.SetError();
                        continue;
                    }

                    try
                    {
                        LogStatus("Installing Playwright browsers...");
                        var exitCode = Microsoft.Playwright.Program.Main(new[] { "install" });

                        if (exitCode != 0)
                        {
                            throw new Exception($"Playwright browser installation failed with exit code {exitCode}");
                        }

                        // start a static file server to serve the published output
                        // Fixed port so IndexedDB persists across runs (same origin = same IDB)
                        var _port = 5585; // SpawnDev.Swarm PMT (RTC uses 5570, ML 5551, ILGPU 5451)
                        var baseUrl = $"https://localhost:{_port}/";
                        testableProject.Server = new StaticFileServer(testableProject.ProjectDetails.WwwRoot, baseUrl);
                        // start https server to serve the Blazor WASM app
                        testableProject.Server.Start();
                        // Desktop test subprocesses inherit this, so they can reach the same server and tracker (as the ML runner).
                        Environment.SetEnvironmentVariable("TEST_SERVER_URL", baseUrl);
                        // ...and pin its certificate by hash (DesktopSwarmTests), so the run does not depend on the machine trusting it.
                        Environment.SetEnvironmentVariable("TEST_SERVER_CERT_SHA256", testableProject.Server.CertSha256);

                        // create a playwright browser, navigate to the app, and enumerate the tests
                        LogStatus("Creating Playwright instance...");
                        testableProject.Playwright = await Playwright.CreateAsync().ConfigureAwait(false);
                        // launch browser
                        // Use persistent context so IndexedDB, localStorage, and
                        // File System Access permissions survive across test runs.
                        // This enables ShaderDebugService's debug folder persistence.
                        var userDataDir = Path.Combine(Path.GetTempPath(), "SpawnDev.Swarm.PlaywrightProfile");
                        Directory.CreateDirectory(userDataDir);
                        // The profile's HTTP cache goes before every run (same step as the Codecs / VoxelEngine / ILGPU
                        // runners). A run publishes fresh files, so the cache holds nothing it needs; site storage stays.
                        // MEASURED here 2026-11-29: the page booted dotnet.js and assemblies cached from a publish hours
                        // earlier (they no longer existed in the publish folder being served), so browser tests ran OLD
                        // code and a test that unconditionally threw was reported as passing.
                        foreach (var cacheDir in new[] { "Cache", "Code Cache" })
                        {
                            var cachePath = Path.Combine(userDataDir, "Default", cacheDir);
                            try { if (Directory.Exists(cachePath)) Directory.Delete(cachePath, true); }
                            catch (Exception ex) { LogStatus($"Could not clear the profile's {cacheDir} ({ex.Message}); stale cached boot files would make the browser run old code"); }
                        }
                        LogStatus($"Launching Chromium (persistent profile: {userDataDir})...");
                        testableProject.BrowserContext = await testableProject.Playwright.Chromium.LaunchPersistentContextAsync(
                            userDataDir,
                            new BrowserTypeLaunchPersistentContextOptions
                            {
                                Headless = false,
                                // Installed Chrome, not Playwright's bundled Chromium: the bundled build exposes
                                // a SOFTWARE WebGPU adapter (swiftshader) and is not what users run (same as the
                                // ILGPU / ML / WebTorrent harnesses). PMT_BROWSER_CHANNEL overrides; "bundled"
                                // selects the bundled Chromium on purpose.
                                Channel = Environment.GetEnvironmentVariable("PMT_BROWSER_CHANNEL") switch
                                {
                                    "bundled" => null,
                                    string s => s,
                                    null => "chrome",
                                },
                                Args = new[]
                                {
                                    // No test here needs a GPU, so Chrome leaves it alone: a run disturbs nobody's measurement, and it works while the
                                    // graphics driver hangs (12-25: a browser that loaded it could not even be ended).
                                    "--disable-gpu",
                                    "--disable-software-rasterizer", // SwiftShader comes in through the Vulkan loader, which loads the driver too
                                    "--disable-gpu-process-for-dx12-info-collection",
                                    "--enable-features=FileSystemAccessPersistentPermission",
                                    "--no-sandbox",
                                    // Auto-grant file system write permission (no prompt)
                                    "--disable-features=FileSystemAccessPermissionPrompt",
                                    "--allow-file-access-from-files",
                                    // WebRTC: fake media devices for testing (no real camera/mic needed)
                                    "--use-fake-device-for-media-stream",
                                    "--use-fake-ui-for-media-stream",
                                    // Trust exactly the test server's certificate, by its public key, so the lane does not
                                    // depend on the machine trusting it (GATEGAMER does not: ERR_CERT_AUTHORITY_INVALID,
                                    // 2026-11-29). Chrome honours this only with a user data dir, which this profile is.
                                    $"--ignore-certificate-errors-spki-list={testableProject.Server.CertSpkiSha256Base64}",
                                }
                            }).ConfigureAwait(false);
                        testableProject.Browser = testableProject.BrowserContext.Browser;
                        // Grant all available permissions to avoid prompts
                        await testableProject.BrowserContext.GrantPermissionsAsync(
                            new[] { "clipboard-read", "clipboard-write", "camera", "microphone" }).ConfigureAwait(false);
                        // new page
                        testableProject.Page = await testableProject.BrowserContext.NewPageAsync().ConfigureAwait(false);

                        // Temporary: capture browser console output containing WGSL dumps to a log file
                        var wgslDumpDir = Path.Combine(project.Directory, "..", "PlaywrightMultiTest", "WGSLDumps");
                        Directory.CreateDirectory(wgslDumpDir);
                        var consoleLogPath = Path.Combine(wgslDumpDir, "browser_console.log");
                        File.WriteAllText(consoleLogPath, ""); // clear previous log
                        var wasmDumpChunks = new System.Collections.Generic.List<string>();
                        testableProject.Page.Console += (_, msg) =>
                        {
                            var text = msg.Text;
                            // Capture Wasm binary dumps: collect base64 chunks and write to disk
                            if (text.StartsWith("[Wasm_DUMP]"))
                            {
                                wasmDumpChunks.Add(text.Substring("[Wasm_DUMP]".Length));
                            }
                            else if (text.StartsWith("[Wasm_DUMP_END]") && wasmDumpChunks.Count > 0)
                            {
                                try
                                {
                                    var b64 = string.Join("", wasmDumpChunks);
                                    var bytes = Convert.FromBase64String(b64);
                                    var wasmPath = Path.Combine(wgslDumpDir, $"wasm_dump_{DateTime.Now:HHmmss}.wasm");
                                    File.WriteAllBytes(wasmPath, bytes);
                                    LogStatus($"Wasm binary dumped: {wasmPath} ({bytes.Length} bytes)");
                                }
                                catch (Exception ex) { LogStatus($"Wasm dump failed: {ex.Message}"); }
                                wasmDumpChunks.Clear();
                            }
                            else if (text.StartsWith("[Wasm_DUMP_START]"))
                            {
                                wasmDumpChunks.Clear();
                            }
                            // Only log messages related to WGSL dumps, Wasm worker traces, or errors
                            if (text.Contains("WGSL") || text.Contains("@compute") || text.Contains("@workgroup_size") || text.Contains("WGSL_DUMP") || text.Contains("GLSL_DUMP") || text.Contains("[WasmWorker]") || text.Contains("[Wasm") || text.Contains("CONV2D_TRACE") || text.Contains("TEX_UNIT") || text.Contains("PREPROCESS_TRACE") || text.Contains("LAYER_TRACE") || text.Contains("LOGITS_TRACE") || text.Contains("CPU_LOGITS") || text.Contains("DISP_TRACE") || text.Contains("TF_OFFSET") || msg.Type == "error")
                            {
                                try
                                {
                                    File.AppendAllText(consoleLogPath, $"[{msg.Type}] {text}\n---END_MSG---\n");
                                }
                                catch { }
                            }
                        };

                        // go to the app's unit tests page.
                        var testPageUrl = new Uri(new Uri(baseUrl), testableProject.TestPage).ToString();
                        LogStatus($"Navigating to {testPageUrl}...");
                        await testableProject.Page.GotoAsync(testPageUrl).ConfigureAwait(false);
                        LogStatus("Page loaded, waiting for test table...");

                        // wait for tests to load
                        await testableProject.Page.WaitForSelectorAsync("table.unit-test-ready", new() { Timeout = 30000 }).ConfigureAwait(false);
                        LogStatus("Test table ready");

                        // Enumerate test rows via a single Page.EvaluateAsync round-trip
                        // instead of one IPC per cell. With ~1000+ rows the per-row
                        // approach took 2-5 minutes of dead time after page render;
                        // batch scrape collapses that to sub-second. Per Tuvok's
                        // 2026-04-25 PMT-enumeration-speedup DevComms.
                        var rowsJson = await testableProject.Page.EvaluateAsync<JsonElement>(@"() => {
                            const rows = document.querySelectorAll('table.unit-test-view tbody tr');
                            return Array.from(rows).map(r => ({
                                typeName: r.querySelector('.test-type-name')?.textContent ?? '',
                                methodName: r.querySelector('.test-method-name')?.textContent ?? ''
                            }));
                        }").ConfigureAwait(false);

                        int totalRows = rowsJson.GetArrayLength();
                        for (int i = 0; i < totalRows; i++)
                        {
                            var row = rowsJson[i];
                            var typeName = row.GetProperty("typeName").GetString() ?? "";
                            var methodName = row.GetProperty("methodName").GetString() ?? "";

                            var rowTest = new ProjectTest(testableProject, typeName, methodName, testPageUrl);

                            if (filter != null && !FilterMatches(filter, rowTest))
                            {
                                continue;
                            }

                            testableProject.Tests.Add(rowTest);
                            _filterSelected++;
                        }
                        LogStatus($"Browser tests enumerated: {testableProject.Tests.Count} tests");

                    }
                    catch (Exception ex)
                    {
                        LogStatus($"Error initializing {project.Name}: {ex.Message}");
                        // The whole browser lane is missing: that must FAIL the run, not just log (it reported Passed with no browser test in it,
                        // found in SpawnDev.WebTorrent 2026-12-15).
                        buildTest.SetError($"{project.Name} published, but its browser lane did not start, so NO browser test ran: {ex.Message}");
                        // A lane that cannot start must FAIL the run, never vanish from it. MEASURED in SpawnDev.RTC's copy of
                        // this runner on GATEGAMER 2026-11-29: the page did not load (ERR_CERT_AUTHORITY_INVALID), this catch
                        // only logged, and the run reported green numbers with every browser test missing.
                        var initTest = new ProjectTest(testableProject, $"Init {project.Name}");
                        initTest.SetError($"Browser lane did not start: {ex.Message}");
                        testableProject.Tests.Add(initTest);
                    }
                }
                else if (project.AppProjectType == ProjectType.Exe)
                {
                    // enumerate tests by calling the console app. by default it will return a list of the tests in the exe

                    var testableProject = new TestableConsole
                    {
                        ProjectDetails = project,
                    };
                    TestableProjects.Add(testableProject);

                    var buildTest = new ProjectTest(testableProject, $"Build {project.Name}");
                    testableProject.Tests.Add(buildTest);

                    // build a publish version of the app for testing
                    LogStatus($"Publishing {project.Name}...");
                    var pubResult = await RunDotnetAsync($"publish \"{project.CsprojPath}\" -c Release", project.Directory).ConfigureAwait(false);
                    LogStatus($"Publish {project.Name}: exit={pubResult}");
                    var publishedBinary = project.ExistingPublishBinary;
                    if (pubResult != 0 || string.IsNullOrEmpty(publishedBinary))
                    {
                        // build failed
                        buildTest.SetError();
                        continue;
                    }

                    // get list of tests by running the exe with a specific argument
                    LogStatus($"Enumerating tests from {Path.GetFileName(publishedBinary)}...");
                    var result = await ProcessRunner.Run(publishedBinary).ConfigureAwait(false);
                    LogStatus($"Enumeration done: exit={result.ExitCode}, lines={result.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length}");
                    var testList = result.Text.Split(new[] { '\n', '\r' }, StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
                    foreach (var test in testList)
                    {
                        // get test type name
                        var typeName = test.Split(".")[0];

                        // get test method name
                        var methodName = test.Split(".")[1];

                        var rowTest = new ProjectTest(testableProject, typeName!, methodName!);
                        if (filter != null && !FilterMatches(filter, rowTest))
                        {
                            continue;
                        }
                        testableProject.Tests.Add(rowTest);
                        _filterSelected++;

                        rowTest.TestFunc = async (page) =>
                        {
                            var result = await ProcessRunner.Run(publishedBinary, rowTest.Name, timeout: 120_000).ConfigureAwait(false);
                            var resultLines = result.Text.Split(new[] { '\n', '\r' }, StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
                            var testResltTest = resultLines.LastOrDefault(o => o.StartsWith("TEST: "))?.Substring(6);
                            var unitTest = testResltTest != null ? JsonSerializer.Deserialize<UnitTest>(testResltTest) : null;
                            if (unitTest == null)
                            {
                                throw new Exception("Test run failed");
                            }
                            var stateMessage = unitTest.ResultText;
                            rowTest.Result = unitTest.Result;

                            if (rowTest.Result == TestResult.Unsupported)
                            {
                                if (string.IsNullOrWhiteSpace(stateMessage))
                                {
                                    stateMessage = "Skipped";
                                }
                            }
                            else if (rowTest.Result == TestResult.Error)
                            {
                                // Use the actual error details from the test runner, not just
                                // the result enum name ("Error"). unitTest.Error contains the
                                // real exception message and stack trace.
                                var errorDetail = !string.IsNullOrWhiteSpace(unitTest.Error)
                                    ? unitTest.Error
                                    : stateMessage;
                                if (string.IsNullOrWhiteSpace(errorDetail))
                                {
                                    errorDetail = "Failed";
                                }
                                rowTest.ResultMessage = errorDetail;
                                throw new Exception(errorDetail);
                            }
                            else
                            {
                                if (string.IsNullOrWhiteSpace(stateMessage))
                                {
                                    stateMessage = "Success";
                                }
                            }

                            rowTest.ResultMessage = stateMessage;
                            rowTest.Result = unitTest.Result;
                            var nmtt = true;
                        };
                    }

                    var nmt11 = true;
                }
            }
            LogStatus($"Init() complete. Total projects={TestableProjects.Count}, " +
                $"total tests={TestableProjects.Sum(p => p.Tests.Count)}");
            var nmt = true;
        }
        IEnumerable<TestCaseData>? _TestCases;
        public IEnumerable<TestCaseData> TestCases => _TestCases ??= GetPlaywrightTasks();

        /// <summary>
        /// Returns all the tests that are found. This is called before StartUp, so you should not rely on any services or infrastructure being available when this is called. You can return any tests you want to run here, and they will be run by the test runner.
        /// </summary>
        /// <returns></returns>
        /// <summary>One harness-level test, or none when the run's filter does not select it.</summary>
        private static IEnumerable<TestCaseData> Synthetic(TestableProject owner, string typeName, string methodName, Func<IPage, Task> testFunc)
        {
            var test = new ProjectTest(owner, typeName, methodName) { TestFunc = testFunc };
            if (_filter != null && !FilterMatches(_filter, test)) yield break;
            _filterSelected++;
            yield return new TestCaseData(test).SetName($"{typeName}.{methodName}").SetCategory(typeName);
        }

        public IEnumerable<TestCaseData> GetPlaywrightTasks()
        {
            Debug.WriteLine("GetPlaywrightTasks()");
            foreach (var testableProject in TestableProjects)
            {
                foreach (var test in testableProject.Tests)
                {
                    var testCaseData = new TestCaseData(test).SetName(test.Name).SetCategory(test.TestTypeName ?? test.Name);
                    yield return testCaseData;
                }
            }

            // Measurement only, never in a gate: Bench.HiddenTabTimers runs when PMT_BENCH=1 (about 9 minutes, its own browser).
            if (Environment.GetEnvironmentVariable("PMT_BENCH")?.Trim() == "1" && TestableProjects.OfType<TestableBlazorWasm>().FirstOrDefault() is { } benchHost)
            {
                var minutes = double.TryParse(Environment.GetEnvironmentVariable("PMT_BENCH_HIDDEN_MINUTES")?.Trim(), out var m) ? m : 7;
                foreach (var t in Synthetic(benchHost, "Bench", "HiddenTabTimers", async _ =>
                    await HiddenTabBench.RunAsync(benchHost, TimeSpan.FromSeconds(60), TimeSpan.FromMinutes(minutes), TimeSpan.FromSeconds(30))))
                    yield return t;
            }

            // A scope that selects nothing must FAIL, not pass green (same rule as the ILGPU harness).
            if (_filter != null && _filterSelected == 0)
            {
                var owner = TestableProjects.FirstOrDefault();
                if (owner != null)
                {
                    var scopeTest = new ProjectTest(owner, "Scope", "FilterSelectedNothing")
                    {
                        TestFunc = (_) => throw new Exception($"PMT_FILTER='{_filter}' selected 0 tests. The filter is a comma-separated list of substrings of the test's type or method name."),
                    };
                    yield return new TestCaseData(scopeTest).SetName("Scope.FilterSelectedNothing").SetCategory("Scope");
                }
            }
        }

        public async Task StartUp()
        {
            Debug.WriteLine("StartUp()");
        }

        /// <summary>
        /// This is called after tests have ran. You can use this to stop any services or infrastructure started in StartUp.
        /// </summary>
        /// <returns></returns>
        public async Task Shutdown()
        {
            Debug.WriteLine("Shutdown()");
            try { if (_serverOnly != null) await _serverOnly.Stop().ConfigureAwait(false); } catch { }
            foreach (var testableProject in TestableProjects)
            {
                if (testableProject is TestableBlazorWasm blazorProj)
                {
                    try { if (blazorProj.Page != null) await blazorProj.Page.CloseAsync().ConfigureAwait(false); } catch { }
                    try { if (blazorProj.BrowserContext != null) await blazorProj.BrowserContext.CloseAsync().ConfigureAwait(false); } catch { }
                    try { if (blazorProj.Browser != null) await blazorProj.Browser.CloseAsync().ConfigureAwait(false); } catch { }
                    try { blazorProj.Playwright?.Dispose(); } catch { }
                    try { if (blazorProj.Server != null) await blazorProj.Server.Stop().ConfigureAwait(false); } catch { }
                }
                else if (testableProject is TestableConsole consoleProj)
                {
                    // do any cleanup needed for console projects
                }
            }
        }
    }
}