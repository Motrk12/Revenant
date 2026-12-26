using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Revenant.Agent.Backup;
using Revenant.Agent.Configuration;
using Revenant.Agent.Execution;
using Revenant.Agent.Security;
using Xunit;

namespace Revenant.Agent.Tests;

/// <summary>Folders for one test: a protected one, the agent's own, and one that is neither.</summary>
internal sealed class GuardLab : IDisposable
{
    public string Home { get; } = Directory.CreateTempSubdirectory("revenant-paths-").FullName;

    public string Protected => Folder("protected");
    public string Agent => Folder("agent");
    public string Elsewhere => Folder("elsewhere");
    public string History => Path.Combine(Agent, "protected-folders.json");

    private string Folder(string name) => Directory.CreateDirectory(Path.Combine(Home, name)).FullName;

    /// <summary>The guard of an agent that starts now with these folders protected.</summary>
    public PathGuard Guard(params string[] roots)
    {
        var folders = new ProtectedFolders(roots.Length > 0 ? roots : [Protected], Agent);
        return new PathGuard(folders, new FolderHistory(History, folders.Roots));
    }

    /// <summary>A link to another folder, of the kind that needs no administrator.</summary>
    public static void Link(string at, string to)
    {
        using var cmd = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{at}\" \"{to}\"") { CreateNoWindow = true, RedirectStandardOutput = true })!;
        cmd.WaitForExit();
        Assert.Equal(0, cmd.ExitCode);
    }

    public static CommandExecutor Executor(PathGuard paths, Firewall? firewall = null) =>
        new(new AgentOptions { SandboxMode = false }, firewall ?? new FakeFirewall().Firewall, paths, NullLogger<CommandExecutor>.Instance);

    public static VerifiedCommand Command(string kind, string target) =>
        new(7, kind, target, "nonce", "2026-12-18T11:01:45+00:00", JsonDocument.Parse("{}").RootElement);

    public void Dispose() => Remove(Home);

    /// <summary>Delete a folder of a test. Of a link in it only the link goes, not what it leads to.</summary>
    public static void Remove(string folder)
    {
        foreach (var inside in Directory.GetDirectories(folder))
        {
            if (new DirectoryInfo(inside).LinkTarget is not null)
            {
                Directory.Delete(inside);
            }
            else
            {
                Remove(inside);
            }
        }

        Directory.Delete(folder, recursive: true);
    }
}

public sealed class PathGuardTests : IDisposable, IRestoreSource
{
    private const string Clean = "as it was";
    private readonly GuardLab _lab = new();

    public void Dispose() => _lab.Dispose();

    public async Task<string?> DownloadAsync(int commandId, Stream to, CancellationToken ct)
    {
        await to.WriteAsync(Encoding.UTF8.GetBytes(Clean), ct);
        return null;
    }

    private Task<ExecutionResult> Restore(PathGuard paths, string path) =>
        new FileRestore(this, new OwnWrites(), Path.Combine(_lab.Agent, "restoring"), paths).RestoreAsync(5, path,
            JsonSerializer.SerializeToElement(new { sha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Clean))) }), default);

    private static ExecutionResult Delete(PathGuard paths, string path) => GuardLab.Executor(paths).Execute(GuardLab.Command("delete", path));

    private static string Put(string folder, string name, string content = "something")
    {
        var path = Path.Combine(folder, name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
        return path;
    }

    [Theory]
    [InlineData(@"C:\Data\a.txt", @"C:\Data\a.txt")]
    [InlineData("C:/Data/a.txt", @"C:\Data\a.txt")]
    [InlineData(@"C:\Data\..\Windows\a.dll", @"C:\Windows\a.dll")]
    [InlineData(@"\\server\share\a.txt", @"\\server\share\a.txt")]
    [InlineData(@"Data\a.txt", null)]
    [InlineData(@"C:a.txt", null)]
    [InlineData(@"\Data\a.txt", null)]
    [InlineData(@"C:\Data\a.txt:hidden.exe", null)] // a stream inside the file
    [InlineData(@"C:\Data\a.txt::$DATA", null)]
    [InlineData(@"\\?\C:\Data\a.txt", null)]
    [InlineData(@"\\.\PhysicalDrive0", null)]
    [InlineData(@"\??\C:\Data\a.txt", null)]
    [InlineData("", null)]
    public void OnlyOrdinaryPathsAreTaken(string path, string? plain) => Assert.Equal(plain, PathGuard.Plain(path));

    [Fact]
    public async Task OnlyFilesInTheProtectedFoldersAreChanged()
    {
        var paths = _lab.Guard();
        var inside = Put(_lab.Protected, @"work\report.txt");
        var outside = Put(_lab.Elsewhere, "report.txt");
        var around = Path.Combine(_lab.Protected, "..", "elsewhere", "report.txt");

        foreach (var path in new[] { outside, around, inside + ":stream", _lab.Protected + "2\\x.txt" })
        {
            Assert.StartsWith("refused", (await Restore(paths, path)).Detail);
            Assert.StartsWith("refused", Delete(paths, path).Detail);
        }

        Assert.Equal("something", File.ReadAllText(outside));
        Assert.True((await Restore(paths, inside)).Success);
        Assert.Equal(Clean, File.ReadAllText(inside));
        Assert.True(Delete(paths, inside).Success);
        Assert.False(File.Exists(inside));
        Assert.True(Delete(paths, inside).Success); // it is gone, which is what was asked for
        Assert.True(Delete(paths, Path.Combine(_lab.Protected, "never", "there.txt")).Success);
        Assert.False(Directory.Exists(Path.Combine(_lab.Protected, "never")));
    }

    [Fact]
    public async Task RevenantsOwnFilesAreNotChanged()
    {
        var paths = _lab.Guard(_lab.Home); // the agent runs from inside a protected folder
        var settings = Put(_lab.Agent, "appsettings.json");
        Assert.Contains("belongs to Revenant", (await Restore(paths, settings)).Detail);
        Assert.Contains("belongs to Revenant", Delete(paths, settings).Detail);

        var link = Path.Combine(_lab.Home, "way-in");
        GuardLab.Link(link, _lab.Agent);
        paths = _lab.Guard(link);
        Assert.Contains("belongs to Revenant", (await Restore(paths, Path.Combine(link, "new", "evil.dll"))).Detail);
        Assert.Contains("belongs to Revenant", Delete(paths, Path.Combine(link, "appsettings.json")).Detail);
        Assert.False(Directory.Exists(Path.Combine(_lab.Agent, "new")));
        Assert.True(File.Exists(settings));
    }

    [Fact]
    public async Task NothingIsWrittenOrDeletedThroughALink()
    {
        var paths = _lab.Guard();
        var victim = Put(_lab.Elsewhere, "system.dll");
        GuardLab.Link(Path.Combine(_lab.Protected, "docs"), _lab.Elsewhere);

        foreach (var name in new[] { "system.dll", "new.dll", @"deeper\new.dll" })
        {
            Assert.Contains("leads to another place", (await Restore(paths, Path.Combine(_lab.Protected, "docs", name))).Detail);
        }

        Assert.Contains("leads to another place", Delete(paths, Path.Combine(_lab.Protected, "docs", "system.dll")).Detail);
        Assert.Equal("something", File.ReadAllText(victim));
        Assert.Equal([victim], Directory.GetFileSystemEntries(_lab.Elsewhere));
    }

    [Fact]
    public async Task AProtectedFolderThatWasSwappedForALinkIsNotFollowed()
    {
        _lab.Guard(); // the agent has seen the folder
        Directory.Delete(_lab.Protected);
        GuardLab.Link(Path.Combine(_lab.Home, "protected"), _lab.Elsewhere);

        var paths = _lab.Guard(); // also after a restart
        Assert.Contains("leads to another place", (await Restore(paths, Path.Combine(_lab.Protected, "evil.dll"))).Detail);
        Assert.Empty(Directory.GetFileSystemEntries(_lab.Elsewhere));

        // Taken out of the settings and added again by somebody who may do that: now it is meant.
        _lab.Guard(_lab.Agent);
        Assert.True((await Restore(_lab.Guard(), Path.Combine(_lab.Protected, "report.txt"))).Success);
        Assert.Equal(Clean, File.ReadAllText(Path.Combine(_lab.Elsewhere, "report.txt")));
    }

    [Fact]
    public async Task AFolderThatWasALinkWhenItWasChosenIsRestored()
    {
        var link = Path.Combine(_lab.Home, "my-documents");
        GuardLab.Link(link, _lab.Elsewhere);
        var paths = _lab.Guard(link);
        Assert.True((await Restore(paths, Path.Combine(link, "sub", "report.txt"))).Success);
        Assert.Equal(Clean, File.ReadAllText(Path.Combine(_lab.Elsewhere, "sub", "report.txt")));
    }

    [Fact]
    public async Task FilesOfAFolderThatIsNotProtectedAnyMoreComeBack()
    {
        var old = Path.Combine(_lab.Protected, "report.txt");
        _lab.Guard();
        var paths = _lab.Guard(_lab.Elsewhere); // since then the person protects another folder
        Assert.True((await Restore(paths, old)).Success);
        Assert.Contains("not in a folder that is protected", (await Restore(paths, Path.Combine(_lab.Home, "other", "x.txt"))).Detail);
    }

    [Fact]
    public async Task AProtectedFolderThatWasDeletedComesBack()
    {
        var paths = _lab.Guard();
        Directory.Delete(_lab.Protected);
        Assert.True((await Restore(paths, Path.Combine(_lab.Home, "protected", "report.txt"))).Success);
    }

    [Fact]
    public void AFolderThatAppearsLaterIsRememberedWhenItIsSeen()
    {
        var late = Path.Combine(_lab.Home, "usb");
        var history = new FolderHistory(_lab.History, [late]);
        Assert.Equal((late, late), history.Of(Path.Combine(late, "x.txt"))); // not there yet
        GuardLab.Link(late, _lab.Elsewhere);
        history.Seen(late);
        Assert.Equal((late, _lab.Elsewhere), history.Of(Path.Combine(late, "x.txt")));
        Assert.Equal((late, _lab.Elsewhere), new FolderHistory(_lab.History, [late]).Of(Path.Combine(late, "x.txt")));
    }

    [Fact]
    public void WhileAFileIsHeldItsFoldersCannotBeSwapped()
    {
        var paths = _lab.Guard();
        var path = Put(_lab.Protected, @"work\report.txt");
        using (var held = paths.Hold(path, create: false, out _))
        {
            Assert.NotNull(held);
            Assert.ThrowsAny<IOException>(() => Directory.Move(Path.Combine(_lab.Protected, "work"), Path.Combine(_lab.Protected, "away")));
            Assert.ThrowsAny<IOException>(() => Directory.Move(_lab.Protected, Path.Combine(_lab.Home, "away")));
            File.WriteAllText(path, "other programs go on working");
        }

        Directory.Move(Path.Combine(_lab.Protected, "work"), Path.Combine(_lab.Protected, "away"));
    }

    [Fact]
    public void QuarantineLooksWhereAProgramReallyIs()
    {
        var ours = Path.Combine(AppContext.BaseDirectory, "Revenant.Agent.runtimeconfig.json");
        File.AppendAllText(ours, ""); // whether or not the build put one there
        GuardLab.Link(Path.Combine(_lab.Home, "mine"), AppContext.BaseDirectory);
        var executor = GuardLab.Executor(_lab.Guard());

        foreach (var path in new[] { ours, Path.Combine(_lab.Home, "mine", Path.GetFileName(ours)) })
        {
            Assert.Contains("belongs to Revenant", executor.Execute(GuardLab.Command("quarantine", path)).Detail);
        }

        Assert.True(File.Exists(ours));
        var stream = executor.Execute(GuardLab.Command("quarantine", Path.Combine(_lab.Home, "a.txt:evil.exe")));
        Assert.Contains("not an ordinary file path", stream.Detail);
    }

    [Fact]
    public void AnAttackersProgramIsMovedAside()
    {
        var program = Put(_lab.Elsewhere, "encryptor.exe", "harmless stand-in");
        GuardLab.Link(Path.Combine(_lab.Home, "way"), _lab.Elsewhere);
        var result = GuardLab.Executor(_lab.Guard()).Execute(GuardLab.Command("quarantine", Path.Combine(_lab.Home, "way", "encryptor.exe")));

        Assert.True(result.Success, result.Detail);
        Assert.False(File.Exists(program));
        var moved = result.Detail["quarantined to ".Length..];
        Assert.Equal("harmless stand-in", File.ReadAllText(moved));
        File.Delete(moved);
    }
}
