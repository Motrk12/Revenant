using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Revenant.Agent.Configuration;
using Revenant.Agent.Execution;
using Revenant.Agent.Security;
using Xunit;

namespace Revenant.Agent.Tests;

/// <summary>
/// 18 December 2026: with the management server on the protected PC, the agent stopped the vault and
/// quarantined python.exe, and the server could not even start again. These are the guards since.
/// </summary>
public class ManagementServerTests
{
    private static readonly DateTimeOffset T0 = DateTimeOffset.Parse("2026-12-18T10:55:00Z");

    [Fact]
    public void InterpretersAreRecognisedByFileName()
    {
        Assert.True(ProcessIdentity.IsScriptHost(@"C:\Users\me\AppData\Local\Programs\Python\Python311\python.exe"));
        Assert.True(ProcessIdentity.IsScriptHost(@"D:\Software Project\.venv\Scripts\PYTHON.EXE"));
        Assert.True(ProcessIdentity.IsScriptHost("C:/tools/node/node.exe"));
        Assert.True(ProcessIdentity.IsScriptHost(" pwsh.exe "));
        Assert.False(ProcessIdentity.IsScriptHost(@"C:\Users\me\Downloads\encryptor.exe"));
        Assert.False(ProcessIdentity.IsScriptHost(@"C:\Users\me\mypython.exe")); // only the exact name
        Assert.False(ProcessIdentity.IsScriptHost(@"C:\Users\me\python.exe.bak"));
    }

    [Fact]
    public void TheServerAndEveryProcessAboveItAreProtected()
    {
        // vault (300) <- the venv's python.exe (200) <- Revenant.exe (100) <- explorer.exe (50) <- 20,
        // a number reused by a program that started after explorer, so not explorer's parent any more.
        var parents = new Dictionary<int, int> { [300] = 200, [200] = 100, [100] = 50, [50] = 20, [301] = 300, [999] = 1 };
        var started = new Dictionary<int, DateTimeOffset>
        {
            [20] = T0.AddHours(2), [50] = T0.AddHours(-3), [100] = T0, [200] = T0.AddSeconds(1),
            [300] = T0.AddSeconds(2), [301] = T0.AddSeconds(9), [999] = T0, [1] = T0.AddDays(-1),
        };

        var pids = ManagementServer.WithAncestors(new HashSet<int> { 300 }, parents, p => started.GetValueOrDefault(p));

        Assert.Equal([50, 100, 200, 300], pids.Order());
        Assert.DoesNotContain(301, pids); // a program the server started may still be stopped
        Assert.DoesNotContain(999, pids); // and so may anything unrelated, such as the simulator
    }

    [Fact]
    public void AnAncestorWhoseStartTimeCannotBeReadEndsTheWalk()
    {
        var parents = new Dictionary<int, int> { [300] = 200, [200] = 100 };
        var started = new Dictionary<int, DateTimeOffset?> { [300] = T0.AddSeconds(2), [200] = T0, [100] = null };

        var pids = ManagementServer.WithAncestors(new HashSet<int> { 300 }, parents, p => started.GetValueOrDefault(p));

        Assert.Equal([200, 300], pids.Order());
    }

    [Fact]
    public void TheIdleAndSystemProcessesAreNeverWalkedInto()
    {
        var parents = new Dictionary<int, int> { [300] = 4, [4] = 0 };
        var pids = ManagementServer.WithAncestors(new HashSet<int> { 300 }, parents, _ => T0);
        Assert.Equal([300], pids);
    }

    [Fact]
    public void FindsThisProcessWhenItListensWhereTheAgentDials()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // the agent's Windows API; the tests also run in the Linux SDK container
        }

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var here = ManagementServer.OnThisPc($"https://127.0.0.1:{port}");
        Assert.True(here.Owns(Environment.ProcessId));
        Assert.True(here.RunsFrom(Process.GetCurrentProcess().MainModule!.FileName));

        var elsewhere = ManagementServer.OnThisPc($"https://203.0.113.7:{port}");
        Assert.Same(ManagementServer.None, elsewhere);
    }

    [Fact]
    public void ATerminateAimedAtTheServerIsRefused()
    {
        const int vault = 999_999; // not running: without the guard the kill would fail differently
        var server = new ManagementServer(new HashSet<int> { vault }, new HashSet<string>());

        var result = Executor().Execute(Command("terminate", $"pid:{vault}"), server);

        Assert.False(result.Success);
        Assert.Contains("management server", result.Detail);
    }

    [Fact]
    public void AnInterpreterIsNeverQuarantined()
    {
        using var dir = new TempDir();
        var python = Path.Combine(dir.Path, "python.exe");
        File.WriteAllText(python, "stand-in for the interpreter");

        var result = Executor().Execute(Command("quarantine", python));

        Assert.False(result.Success);
        Assert.Contains("interpreter", result.Detail);
        Assert.True(File.Exists(python));
    }

    [Fact]
    public void TheServersOwnProgramIsNeverQuarantined()
    {
        using var dir = new TempDir();
        var launcher = Path.Combine(dir.Path, "Revenant.exe");
        File.WriteAllText(launcher, "stand-in for the launcher");
        var server = new ManagementServer(new HashSet<int>(), new HashSet<string>(StringComparer.OrdinalIgnoreCase) { launcher });

        var result = Executor().Execute(Command("quarantine", launcher.ToUpperInvariant()), server);

        Assert.False(result.Success);
        Assert.Contains("management server", result.Detail);
        Assert.True(File.Exists(launcher));
    }

    private static CommandExecutor Executor() =>
        new(new AgentOptions { SandboxMode = false }, NullLogger<CommandExecutor>.Instance);

    private static VerifiedCommand Command(string kind, string target) =>
        new(7, kind, target, "nonce", "2026-12-18T11:01:45+00:00", JsonDocument.Parse("{}").RootElement);

    private sealed class TempDir : IDisposable
    {
        public string Path { get; } = Directory.CreateTempSubdirectory("revenant-guard-").FullName;

        public void Dispose() => Directory.Delete(Path, recursive: true);
    }
}
