using Microsoft.Extensions.DependencyInjection;
using SpawnDev.SpawnJS.Cryptography;
using SpawnDev.Swarm.DemoConsole.UnitTests;
using SpawnDev.UnitTesting;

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
