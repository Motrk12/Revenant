using Revenant.Agent.App;
using Xunit;

namespace Revenant.Agent.Tests;

/// <summary>Updating an installed agent from a new download, on folders made for the test.</summary>
public sealed class UpdateTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "revenant-update-" + Guid.NewGuid().ToString("N"));
    private string New => Path.Combine(_root, "download");
    private string Installed => Path.Combine(_root, "installed");
    private string InstalledExe => Path.Combine(Installed, "Revenant.Agent.exe");

    public UpdateTests()
    {
        Put(New, "Revenant.Agent.exe", "new agent");
        Put(New, "RevenantAgent.exe", "new window");
        Put(New, "added.dll", "added");
        Put(New, @"de\words.dll", "new words");
        Put(New, "appsettings.json", "defaults");

        Put(Installed, "Revenant.Agent.exe", "old agent");
        Put(Installed, "RevenantAgent.exe", "old window");
        Put(Installed, @"de\words.dll", "old words");
        Put(Installed, "appsettings.json", "my settings");
        Put(Installed, @"certs\agent.pfx", "my certificate");
        Put(Installed, @"spool\1.json", "a report that waits");
        Put(Installed, "stored-files.jsonl", "what is stored");
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private static void Put(string folder, string file, string content)
    {
        var path = Path.Combine(folder, file);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
    }

    private Dictionary<string, string> InstalledFiles() =>
        Directory.EnumerateFiles(Installed, "*", SearchOption.AllDirectories)
            .ToDictionary(f => Path.GetRelativePath(Installed, f), File.ReadAllText);

    [Fact]
    public void ReplacesTheProgramAndKeepsWhatBelongsToThisPc()
    {
        AgentUpdate.Find(New, InstalledExe)!.ReplaceFiles();

        Assert.Equal(new Dictionary<string, string>
        {
            ["Revenant.Agent.exe"] = "new agent",
            ["RevenantAgent.exe"] = "new window",
            ["added.dll"] = "added",
            [@"de\words.dll"] = "new words",
            ["appsettings.json"] = "my settings",
            [@"certs\agent.pfx"] = "my certificate",
            [@"spool\1.json"] = "a report that waits",
            ["stored-files.jsonl"] = "what is stored",
        }, InstalledFiles());
        Assert.Equal(5, Directory.GetFiles(New, "*", SearchOption.AllDirectories).Length); // the download stays usable
    }

    [Fact]
    public void AFileThatCannotBeReplacedLeavesEverythingAsItWas()
    {
        var before = InstalledFiles();
        var update = AgentUpdate.Find(New, InstalledExe)!;

        using (new FileStream(InstalledExe, FileMode.Open, FileAccess.Read, FileShare.Read)) // the last one to be replaced
        {
            var ex = Assert.Throws<IOException>(update.ReplaceFiles);
            Assert.Contains("nothing was changed", ex.Message);
        }

        Assert.Equal(before, InstalledFiles());
        update.ReplaceFiles(); // and once it is free, it works
        Assert.Equal("new agent", File.ReadAllText(InstalledExe));
    }

    [Fact]
    public void ADownloadThatCannotBeReadChangesNothing()
    {
        var before = InstalledFiles();
        using (new FileStream(Path.Combine(New, "added.dll"), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.Throws<IOException>(AgentUpdate.Find(New, InstalledExe)!.ReplaceFiles);
        }

        Assert.Equal(before, InstalledFiles());
    }

    [Fact]
    public void OnlyAnotherConnectedInstallationCanBeUpdated()
    {
        Assert.Null(AgentUpdate.Find(New, null));                               // nothing installed
        Assert.Null(AgentUpdate.Find(Installed + "\\", InstalledExe));          // opened from where it is installed
        Assert.Null(AgentUpdate.Find(Installed.ToUpperInvariant(), InstalledExe));
        Assert.NotNull(AgentUpdate.Find(New + "\\", InstalledExe));
        File.Delete(Path.Combine(Installed, "certs", "agent.pfx"));
        Assert.Null(AgentUpdate.Find(New, InstalledExe));                       // installed but never connected
    }

    [Fact]
    public void KnowsWhichOfTheTwoIsNewer()
    {
        var update = AgentUpdate.Find(New, InstalledExe)!;
        var real = typeof(Worker).Assembly.Location;
        File.Copy(real, Path.Combine(New, "Revenant.Agent.exe"), overwrite: true);
        Assert.True(update.IsNewer);                                            // over one that was cut short
        Assert.Equal(typeof(Worker).Assembly.GetName().Version, update.NewVersion);
        File.Copy(real, InstalledExe, overwrite: true);
        Assert.False(update.IsNewer);
        File.Delete(InstalledExe);
        Assert.True(update.IsNewer);
    }
}
