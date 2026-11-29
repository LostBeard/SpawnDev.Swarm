using Microsoft.Extensions.DependencyInjection;
using SpawnDev.SpawnJS.Cryptography;
using SpawnDev.Swarm.DemoConsole.UnitTests;
using SpawnDev.UnitTesting;

// Measurement modes (PLAN-Swarm open item 3: lease timing from real reconnect times). Not part of the test lanes.
if (args.Length >= 2 && args[0] == "bench-reconnect")
    return await SpawnDev.Swarm.DemoConsole.ReconnectBench.RunAsync(args[1], args.Length > 2 ? int.Parse(args[2]) : 5);
if (args.Length >= 7 && args[0] == "bench-peer")
    return await SpawnDev.Swarm.DemoConsole.ReconnectBench.PeerAsync(args[1], args[2], args[3], args[4], args[5], args[6]);

try
{
    var services = new ServiceCollection();
    // The desktop's crypto (System.Security.Cryptography). The shared tests run against it on this lane.
    services.AddSingleton<DotNetCrypto>();
    services.AddSingleton<DesktopSwarmTests>();
    var sp = services.BuildServiceProvider();
    var runner = new UnitTestRunner(sp, true);
    await ConsoleRunner.Run(args, runner);
}
catch (Exception ex)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}
return 0;
