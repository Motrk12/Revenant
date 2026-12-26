using System.Security.AccessControl;
using System.Security.Principal;
using Revenant.Launcher;
using Xunit;

namespace Revenant.Launcher.Tests;

/// <summary>Choosing and moving the data folder, on small folders made for the test.</summary>
public sealed class DataFolderTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "revenant-data-" + Guid.NewGuid().ToString("N"));
    private string From => Path.Combine(_root, "old");
    private string To => Path.Combine(_root, "disk", "Revenant");
    private string? _saved;

    public DataFolderTests()
    {
        Put("revenant.db", "incidents");
        Put(@"vault\index.db", "versions");
        Put(@"vault\blobs\1\ab\1.bin", new string('x', 3_000_000));
        Put(@"logs\backend.log", "");
        Directory.CreateDirectory(Path.Combine(From, "vault", "incoming"));
        Directory.CreateDirectory(Path.Combine(_root, "disk"));
        File.SetLastWriteTimeUtc(Path.Combine(From, "vault", "index.db"), new DateTime(2025, 1, 2, 3, 4, 5, DateTimeKind.Utc));
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private void Put(string file, string content)
    {
        var path = Path.Combine(From, file);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
    }

    private static Dictionary<string, string> Files(string folder) =>
        Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories)
            .ToDictionary(f => Path.GetRelativePath(folder, f), File.ReadAllText);

    private (int Files, long Bytes, string? Left) Move(string? to = null, bool keepOld = false) =>
        DataFolder.Move(From, to ?? To, keepOld, dir => _saved = dir, _ => { });

    [Fact]
    public void Moves_everything_and_deletes_the_old_folder()
    {
        var before = Files(From);
        var moved = Move(To + "\\");

        Assert.Equal(before, Files(To));
        Assert.Equal((4, null), (moved.Files, moved.Left));
        Assert.True(Directory.Exists(Path.Combine(To, "vault", "incoming"))); // empty folders too
        Assert.Equal(2025, File.GetLastWriteTimeUtc(Path.Combine(To, "vault", "index.db")).Year);
        Assert.False(Directory.Exists(From));
        Assert.Equal(To, _saved);
        Assert.Equal([To], Directory.GetDirectories(Path.Combine(_root, "disk")));
    }

    [Fact]
    public void Can_leave_the_old_folder_where_it_is()
    {
        var before = Files(From);
        Assert.Equal(From, Move(keepOld: true).Left);
        Assert.Equal(before, Files(From));
        Assert.Equal(before, Files(To));
        Assert.Equal(To, _saved);
    }

    [Fact]
    public void Other_users_of_the_computer_do_not_get_into_the_new_folder()
    {
        Move();
        var rules = new FileInfo(Path.Combine(To, "vault", "blobs", "1", "ab", "1.bin")).GetAccessControl()
            .GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Select(r => r.IdentityReference.Value).Distinct().Order();
        Assert.Equal(new[] { "S-1-5-18", "S-1-5-32-544", WindowsIdentity.GetCurrent().User!.Value }.Order(), rules);
    }

    [Fact]
    public void Nothing_moves_while_Revenant_runs()
    {
        // The way SQLite opens a database.
        using var running = new FileStream(Path.Combine(From, "revenant.db"), FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        var ex = Assert.Throws<LaunchException>(() => Move());
        Assert.Contains("Revenant is running", ex.Message);
        AssertUntouched();
    }

    [Fact]
    public void A_file_that_cannot_be_read_leaves_everything_as_it_was()
    {
        using (new FileStream(Path.Combine(From, @"vault\blobs\1\ab\1.bin"), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var ex = Assert.Throws<LaunchException>(() => Move());
            Assert.Contains("Nothing has changed", ex.Message);
        }

        AssertUntouched();
        Directory.CreateDirectory(To + ".moving"); // what a power cut would leave
        File.WriteAllText(Path.Combine(To + ".moving", "half"), "");
        Move();
        Assert.Equal(4, Files(To).Count);
    }

    [Fact]
    public void The_old_folder_stays_when_the_new_one_cannot_be_remembered()
    {
        var ex = Assert.Throws<LaunchException>(() =>
            DataFolder.Move(From, To, false, _ => throw new UnauthorizedAccessException("read-only"), _ => { }));
        Assert.Contains($"DATA_DIR={To}", ex.Message);
        Assert.Equal(4, Files(From).Count);
        Assert.Equal(4, Files(To).Count);
    }

    [Fact]
    public void Refuses_a_folder_it_cannot_use()
    {
        Directory.CreateDirectory(To);
        File.WriteAllText(Path.Combine(To, "mine.txt"), "");
        foreach (var to in new[] { To, From, Path.Combine(From, "inside"), _root, "relative", Path.GetPathRoot(_root)!, Path.Combine(To, "mine.txt") })
        {
            Assert.Throws<LaunchException>(() => Move(to));
        }

        Assert.Equal(4, Files(From).Count);
        Assert.Null(_saved);
        Assert.Equal(["mine.txt"], Files(To).Keys);
        Assert.Throws<LaunchException>(() => DataFolder.Move(Path.Combine(_root, "disk"), Path.Combine(_root, "x"), false, _ => { }, _ => { }));
    }

    private void AssertUntouched()
    {
        Assert.Equal(4, Directory.GetFiles(From, "*", SearchOption.AllDirectories).Length);
        Assert.Empty(Directory.GetFileSystemEntries(Path.Combine(_root, "disk")));
        Assert.Null(_saved);
    }

    [Fact]
    public void Uses_the_option_then_the_setting_then_the_profile()
    {
        var env = new Dictionary<string, string> { ["DATA_DIR"] = From + "\\" };
        Assert.Equal(@"C:\x", DataFolder.Choose(@"C:\x", env));
        Assert.Equal(From, DataFolder.Choose(null, env));
        Assert.Equal(Paths.DefaultDataDir(), DataFolder.Choose(null, new Dictionary<string, string>()));
    }

    [Fact]
    public void Does_not_start_empty_when_the_chosen_folder_is_missing()
    {
        var gone = Path.Combine(_root, "unplugged");
        var ex = Assert.Throws<LaunchException>(() => DataFolder.Choose(null, new Dictionary<string, string> { ["DATA_DIR"] = gone }));
        Assert.Contains("Is its disk connected", ex.Message);
        Assert.False(Directory.Exists(gone));
        Assert.Throws<LaunchException>(() => DataFolder.Choose(null, new Dictionary<string, string> { ["DATA_DIR"] = "Revenant" }));
    }

    [Fact]
    public void Remembers_the_folder_in_the_env_file_without_touching_the_rest()
    {
        Assert.Equal("A=1\nDATA_DIR=D:\\R\n", EnvFile.With("A=1\n", "DATA_DIR", @"D:\R"));
        Assert.Equal("A=1\r\nDATA_DIR=D:\\R\r\nB=\r\n", EnvFile.With("A=1\r\nDATA_DIR=C:\\old $1\r\nB=\r\n", "DATA_DIR", @"D:\R"));
        Assert.Equal("# DATA_DIR=x\nA=1\nDATA_DIR=D:\\$1\n", EnvFile.With("# DATA_DIR=x\nA=1", "DATA_DIR", @"D:\$1"));

        Directory.CreateDirectory(Path.Combine(_root, "infra"));
        var file = Path.Combine(_root, "infra", ".env");
        File.WriteAllText(file, "OPERATOR_TOKEN=abc\n");
        EnvFile.Save(_root, "DATA_DIR", To);
        Assert.Equal(new Dictionary<string, string> { ["OPERATOR_TOKEN"] = "abc", ["DATA_DIR"] = To }, EnvFile.Parse(File.ReadAllLines(file)));
        Assert.Equal([file], Directory.GetFiles(Path.Combine(_root, "infra")));
    }

    [Fact]
    public void Understands_the_options()
    {
        var o = Options.Parse(["--move-data", @"D:\Revenant", "--keep-old"]);
        Assert.Equal((@"D:\Revenant", true), (o.MoveDataTo, o.KeepOld));
        Assert.Throws<ArgumentException>(() => Options.Parse(["--move-data"]));
    }
}
