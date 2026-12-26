using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using Revenant.Agent.Backup;
using Revenant.Agent.Configuration;
using Revenant.Agent.Monitoring;
using Xunit;

namespace Revenant.Agent.Tests;

/// <summary>A protected folder, a vault that can be told to misbehave, and both upload lanes.</summary>
internal sealed class BackupLab : IBackupStore, IDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly List<Task> _running = [];

    public BackupLab(string? home = null)
    {
        Home = home ?? Directory.CreateTempSubdirectory("revenant-backup-").FullName;
        Protected = Directory.CreateDirectory(Path.Combine(Home, "documents")).FullName;
        Agent = Directory.CreateDirectory(Path.Combine(Home, "agent")).FullName;
        Record = new BackupRecord(RecordFile, NullLogger.Instance);
        Folders = new ProtectedFolders([Protected], Agent);
        Changed = new ChangedFiles(Folders, this, Record, Reports, () => EndpointId, NullLogger<ChangedFiles>.Instance, Timing);
        First = new FirstBackup(Folders, this, Record, Changed, Reports,
            () => EndpointId, NullLogger<FirstBackup>.Instance, Timing);
    }

    public static BackupTiming Timing { get; } = new()
    {
        Settle = TimeSpan.FromSeconds(60),
        ReadAgain = [TimeSpan.FromMilliseconds(20), TimeSpan.FromMilliseconds(50)],
        BackOff = TimeSpan.FromMilliseconds(20),
        LongestBackOff = TimeSpan.FromMilliseconds(50),
        Soon = TimeSpan.FromMilliseconds(50),
        Later = TimeSpan.FromMilliseconds(100),
        Regularly = TimeSpan.FromMinutes(10),
        Tick = TimeSpan.FromMilliseconds(5),
    };

    public string Home { get; }
    public string Protected { get; }
    public string Agent { get; }
    public string RecordFile => Path.Combine(Agent, "stored-files.jsonl");
    public int EndpointId { get; set; } = 7;
    public ProtectedFolders Folders { get; }
    public BackupRecord Record { get; }
    public BackupReports Reports { get; } = new();
    public ChangedFiles Changed { get; }
    public FirstBackup First { get; }

    // ---- the vault
    public ConcurrentQueue<(string Name, string Sha256, bool CanWait)> Pushed { get; } = new();
    public Func<string, PushOutcome?> Trouble { get; set; } = _ => null;
    public bool Answers { get; set; } = true;
    public int Tries;

    public async Task<PushResult> PushAsync(int endpointId, string path, string sha256, bool canWait, CancellationToken ct)
    {
        Assert.Equal(7, endpointId);
        Interlocked.Increment(ref Tries);
        await Task.Yield();
        if (Trouble(Path.GetFileName(path)) is { } outcome)
        {
            return new PushResult(outcome, "test");
        }

        if (!File.Exists(path))
        {
            return new PushResult(PushOutcome.Gone);
        }

        if (Hash(path) != sha256)
        {
            return new PushResult(PushOutcome.Changed);
        }

        Pushed.Enqueue((Path.GetFileName(path), sha256, canWait));
        return new PushResult(PushOutcome.Stored);
    }

    public Task<bool> AnswersAsync(CancellationToken ct) => Task.FromResult(Answers);

    // ---- what a test does
    public string Write(string name, string content, int ageMinutes = 60)
    {
        var path = Path.Combine(Protected, name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
        var then = DateTime.UtcNow.AddMinutes(-ageMinutes);
        File.SetCreationTimeUtc(path, then);
        File.SetLastWriteTimeUtc(path, then);
        return path;
    }

    public void See(string path) =>
        Changed.Add(path, (FileMeasure.Measure(path, 0.9, out var written), written));

    public void StartChanged() => _running.Add(Changed.RunAsync(_stop.Token));

    public void StartFirst() => _running.Add(First.RunAsync(_stop.Token));

    public void SaveReported() => Record.Save([.. Reports.Take(1000).Select(r => (r.Path, r.Copy))]);

    public static string Hash(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();

    public static async Task Until(Func<bool> condition, string what)
    {
        var clock = Stopwatch.StartNew();
        while (!condition())
        {
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"waited 10 s for: {what}");
            await Task.Delay(5, TestContext.Current.CancellationToken);
        }
    }

    public Task UntilDone() => Until(() => First.Status.State == BackupStatus.Done, "the first backup");

    public void Dispose()
    {
        _stop.Cancel();
        Task.WaitAll([.. _running], TimeSpan.FromSeconds(10));
    }
}

public class ProtectedFoldersTests
{
    private static List<string> Names(ProtectedFolders folders) =>
        [.. folders.Roots.SelectMany(folders.Files).Select(f => Path.GetFileName(f.Path)).Order()];

    [Fact]
    public void AFolderInsideAnotherIsNotLookedAtTwice()
    {
        var folders = new ProtectedFolders([@"C:\Data\Work\", @"c:\data", @"C:\Database", "", @"C:\Data"], @"C:\Agent");
        Assert.Equal([@"c:\data", @"C:\Database"], folders.Roots);
    }

    [Fact]
    public void RevenantsOwnFilesAndOfficeLockFilesAreLeftOutAndHiddenOnesAreNot()
    {
        using var lab = new BackupLab();
        lab.Write("report.docx", "a");
        lab.Write("~$report.docx", "owner");
        lab.Write(@"mine\AppData\Local\Revenant\vault\version", "a copy of a copy");
        File.SetAttributes(lab.Write("hidden.txt", "b"), FileAttributes.Hidden);
        File.SetAttributes(lab.Write("desktop.ini", "c"), FileAttributes.Hidden | FileAttributes.System);
        File.WriteAllText(Path.Combine(lab.Agent, "status.json"), "{}");

        Assert.Equal(["hidden.txt", "report.docx"], Names(new ProtectedFolders([lab.Home], lab.Agent)));
    }

    [Fact]
    public void AJunctionIsNotFollowed()
    {
        using var lab = new BackupLab();
        lab.Write("report.docx", "a");
        var elsewhere = Directory.CreateDirectory(Path.Combine(lab.Home, "elsewhere")).FullName;
        File.WriteAllText(Path.Combine(elsewhere, "not-protected.txt"), "x");
        Link(Path.Combine(lab.Protected, "out"), elsewhere);
        Link(Path.Combine(lab.Protected, "round-in-circles"), lab.Protected);

        Assert.Equal(["report.docx"], Names(new ProtectedFolders([lab.Protected], lab.Agent)));
    }

    [Theory]
    [InlineData(0x0040_0000, true)]  // OneDrive, online only
    [InlineData(0x0004_0000, true)]
    [InlineData(0x0000_1000, true)]  // offline
    [InlineData(0x0000_0020, false)] // an ordinary file
    [InlineData(0x0008_0020, false)] // OneDrive, always kept on this device
    public void AFileThatIsOnlyInTheCloudIsRecognised(int attributes, bool cloudOnly) =>
        Assert.Equal(cloudOnly, ProtectedFolders.IsCloudOnly((FileAttributes)attributes));

    private static void Link(string from, string to)
    {
        var info = new ProcessStartInfo("cmd.exe") { CreateNoWindow = true, UseShellExecute = false };
        foreach (var word in new[] { "/c", "mklink", "/J", from, to })
        {
            info.ArgumentList.Add(word);
        }

        using var process = Process.Start(info)!;
        process.WaitForExit();
        Assert.True(Directory.Exists(from));
    }
}

public class BackupRecordTests
{
    private static readonly StoredCopy Copy =
        new(5, new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc), Guid.NewGuid());

    private static string NewFile() => Path.Combine(Directory.CreateTempSubdirectory("revenant-record-").FullName, "stored.jsonl");

    private static BackupRecord Open(string file) => new(file, NullLogger.Instance);

    [Fact]
    public void OnlyWhatTheServerWasToldAboutIsStillKnownAfterARestart()
    {
        var file = NewFile();
        var record = Open(file);
        record.BelongTo(1, "a/b");
        record.Remember(@"C:\d\told.txt", Copy);
        record.Remember(@"C:\d\not told.txt", Copy);
        record.Save([(@"C:\d\told.txt", Copy)]);

        var again = Open(file);
        Assert.True(again.TryGet(@"C:\D\TOLD.TXT", out var copy));
        Assert.Equal(Copy, copy);
        Assert.False(again.TryGet(@"C:\d\not told.txt", out _));
        Assert.False(again.BelongTo(1, "a/b"));
        Assert.Equal(1, again.Count);
    }

    [Fact]
    public void ALineCutOffByAPowerCutCostsOnlyThatLine()
    {
        var file = NewFile();
        var record = Open(file);
        record.BelongTo(1, "a/b");
        record.Save([("one", Copy), ("two", Copy)]);
        File.AppendAllText(file, """{"path":"thr""");

        Open(file).Save([("four", Copy)]);

        var again = Open(file);
        Assert.True(again.TryGet("two", out _));
        Assert.True(again.TryGet("four", out _));
        Assert.False(again.BelongTo(1, "a/b"));
    }

    [Theory]
    [InlineData(1, "a/b", false)]
    [InlineData(1, null, false)]    // the server cannot reach its vault: no conclusion
    [InlineData(1, "a/other", true)] // a new vault
    [InlineData(1, "new/b", true)]  // a new database
    [InlineData(2, "a/b", true)]    // connected again as another PC
    public void AnotherServerOrVaultHasNoneOfTheFiles(int endpoint, string? set, bool emptied)
    {
        var file = NewFile();
        var record = Open(file);
        record.BelongTo(1, "a/b");
        record.Save([("one", Copy)]);

        Assert.Equal(emptied, record.BelongTo(endpoint, set));
        Assert.Equal(emptied ? 0 : 1, record.Count);
        Assert.Equal(emptied ? 0 : 1, Open(file).Count);
    }

    [Fact]
    public void AServersFolderOnThisPcIsLeftOutOnceTheServerNamesIt()
    {
        using var lab = new BackupLab();
        lab.Write("report.docx", "a");
        var copy = lab.Write(@"Revenant\vault\blobs\1.bin", "a copy");
        lab.Write(@"Revenant files\mine.txt", "b"); // only the name begins alike
        var folders = new ProtectedFolders([lab.Protected], lab.Agent);
        Assert.Equal(3, folders.Files(lab.Protected).Count());

        Assert.False(folders.LeaveOut(null));
        Assert.False(folders.LeaveOut("Revenant"));
        Assert.True(folders.LeaveOut(Path.Combine(lab.Protected, "revenant")));
        Assert.False(folders.LeaveOut(Path.Combine(lab.Protected, "Revenant") + "\\")); // no news

        Assert.True(folders.IsOurOwn(copy));
        Assert.Equal(["mine.txt", "report.docx"], folders.Files(lab.Protected).Select(f => Path.GetFileName(f.Path)).Order());
        Assert.Equal(2, new ProtectedFolders([lab.Protected], lab.Agent, Path.Combine(lab.Protected, "Revenant")).Files(lab.Protected).Count());

        Assert.True(folders.LeaveOut(null)); // the server is another machine now, so this is a folder like any other
        Assert.Equal(3, folders.Files(lab.Protected).Count());
    }

    [Fact]
    public void AServerThatNamesItsBackupsLaterIsTheSameServer()
    {
        var file = NewFile();
        var record = Open(file);
        record.BelongTo(1, null);
        record.Save([("one", Copy)]);
        Assert.False(record.BelongTo(1, "a/b"));

        Assert.True(Open(file).BelongTo(1, "a/c"));
    }

    [Fact]
    public void FilesDeletedLongAgoAreClearedOut()
    {
        var file = NewFile();
        var record = Open(file);
        record.BelongTo(1, "a/b");
        record.Save([("here", Copy), ("gone", Copy)]);
        record.Tidy(path => path == "here");
        Assert.Equal(1, Open(file).Count);
    }
}

public class FirstBackupTests
{
    [Fact]
    public async Task EveryFileThatWasThereIsCopiedOnceTheMostRecentFirst()
    {
        using var lab = new BackupLab();
        lab.Write("old.txt", "old", ageMinutes: 5000);
        lab.Write(@"sub\recent.txt", "recent", ageMinutes: 10);
        lab.Write("empty.txt", "", ageMinutes: 6000);
        lab.Record.BelongTo(7, "a/b");
        lab.StartFirst();
        await lab.UntilDone();

        Assert.Equal(["recent.txt", "old.txt", "empty.txt"], lab.Pushed.Select(p => p.Name));
        Assert.All(lab.Pushed, p => Assert.True(p.CanWait));
        Assert.All(lab.Reports.Take(10), r => Assert.True(r.Found));
        Assert.Equal((3, 3, 9L, 9L), (lab.First.Status.FilesTotal, lab.First.Status.FilesStored,
            lab.First.Status.BytesTotal, lab.First.Status.BytesStored));
    }

    [Fact]
    public async Task AfterARestartOnlyWhatChangedMeanwhileIsCopied()
    {
        string home;
        using (var before = new BackupLab())
        {
            home = before.Home;
            before.Write("same.txt", "same");
            before.Write("edited.txt", "first");
            before.Write("touched.txt", "touched");
            before.Record.BelongTo(7, "a/b");
            before.StartFirst();
            await before.UntilDone();
            before.SaveReported();
        }

        using var lab = new BackupLab(home);
        lab.Write("edited.txt", "second", ageMinutes: 30);
        lab.Write("touched.txt", "touched", ageMinutes: 30); // a new date, the same content
        lab.Record.BelongTo(7, "a/b");
        lab.StartFirst();
        await lab.UntilDone();

        Assert.Equal(["edited.txt"], lab.Pushed.Select(p => p.Name));
        Assert.Equal(3, lab.First.Status.FilesStored);
    }

    [Fact]
    public async Task WhenTheServersBackupsAreGoneEverythingIsCopiedAgain()
    {
        using var lab = new BackupLab();
        lab.Write("a.txt", "a");
        lab.Record.BelongTo(7, "a/b");
        lab.StartFirst();
        await lab.UntilDone();

        Assert.True(lab.Record.BelongTo(7, "a/new"));
        lab.First.StartOver();
        await BackupLab.Until(() => lab.Pushed.Count == 2, "the second copy");
    }

    [Fact]
    public async Task NothingIsCopiedBeforeTheServerHasNamedThisPc()
    {
        using var lab = new BackupLab { EndpointId = 0 };
        lab.Write("a.txt", "a");
        lab.StartFirst();
        await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.Equal(0, lab.Tries);
        Assert.Equal(BackupStatus.Waiting, lab.First.Status.State);

        lab.EndpointId = 7;
        lab.Record.BelongTo(7, "a/b");
        await lab.UntilDone();
        Assert.Single(lab.Pushed);
    }

    [Fact]
    public async Task AFileInUseIsCountedAndCopiedOnceItIsFree()
    {
        using var lab = new BackupLab();
        lab.Write("free.txt", "free");
        var path = lab.Write("mail.pst", "mail");
        lab.Record.BelongTo(7, "a/b");
        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            lab.StartFirst();
            await lab.UntilDone();
            Assert.Equal((1, 1, 2), (lab.First.Status.Unreadable, lab.First.Status.FilesStored, lab.First.Status.FilesTotal));
        }

        await BackupLab.Until(() => lab.Pushed.Count == 2, "the file that was in use");
        await BackupLab.Until(() => lab.First.Status is { State: BackupStatus.Done, Unreadable: 0 }, "the count");
    }

    [Fact]
    public async Task ItWaitsForAVaultThatIsAwayAndGoesOn()
    {
        using var lab = new BackupLab { Answers = false, Trouble = _ => PushOutcome.Unreachable };
        lab.Write("a.txt", "a");
        lab.Write("b.txt", "b");
        lab.Record.BelongTo(7, "a/b");
        lab.StartFirst();
        await BackupLab.Until(() => lab.Tries > 6, "several tries");
        await BackupLab.Until(() => lab.First.Status.Problem is not null, "the reason");
        Assert.Empty(lab.Pushed);
        Assert.Equal(0, lab.First.Status.Unreadable);

        lab.Trouble = _ => null;
        await lab.UntilDone();
        Assert.Equal(2, lab.Pushed.Count);
        Assert.Null(lab.First.Status.Problem);
    }

    [Fact]
    public async Task OneFileWhoseUploadKeepsBreakingDoesNotHoldUpTheOthers()
    {
        using var lab = new BackupLab { Trouble = name => name == "bad.iso" ? PushOutcome.Unreachable : null };
        lab.Write("bad.iso", "bad", ageMinutes: 5);
        lab.Write("good.txt", "good", ageMinutes: 50);
        lab.Record.BelongTo(7, "a/b");
        lab.StartFirst();
        await lab.UntilDone();

        Assert.Equal(["good.txt"], lab.Pushed.Select(p => p.Name));
        Assert.Equal(1, lab.First.Status.Unreadable);
    }

    [Fact]
    public async Task APcTheVaultRefusesDoesNotPassOverItsFiles()
    {
        using var lab = new BackupLab { Trouble = _ => PushOutcome.Refused };
        lab.Write("a.txt", "a");
        lab.Record.BelongTo(7, "a/b");
        lab.StartFirst();
        await BackupLab.Until(() => lab.Tries > 6, "several tries");
        Assert.Equal(0, lab.First.Status.Unreadable);
        Assert.NotEqual(BackupStatus.Done, lab.First.Status.State);
    }

    [Fact]
    public async Task AFullDiskIsReportedAndTriedAgain()
    {
        using var lab = new BackupLab { Trouble = name => name == "big.iso" ? PushOutcome.NoRoom : null };
        lab.Write("big.iso", "big", ageMinutes: 5);
        lab.Write("small.txt", "small", ageMinutes: 50);
        lab.Record.BelongTo(7, "a/b");
        lab.StartFirst();
        await BackupLab.Until(() => lab.First.Status is { State: BackupStatus.Waiting, Problem: not null }, "the reason");
        Assert.Equal(["small.txt"], lab.Pushed.Select(p => p.Name)); // there was still room for it

        lab.Trouble = _ => null;
        await lab.UntilDone();
        Assert.Equal(2, lab.Pushed.Count);
    }

    [Fact]
    public async Task AFileWrittenJustNowIsLeftToTheWatcher()
    {
        using var lab = new BackupLab();
        var path = lab.Write("now.txt", "now", ageMinutes: 0);
        lab.Record.BelongTo(7, "a/b");
        lab.StartFirst();
        await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.Empty(lab.Pushed);

        lab.StartChanged();
        lab.See(path);
        await lab.UntilDone();
        await BackupLab.Until(() => lab.First.Status.FilesStored == 1, "the count");
        Assert.False(Assert.Single(lab.Pushed).CanWait);
        Assert.False(Assert.Single(lab.Reports.Take(5)).Found);
    }

    [Fact]
    public async Task AFolderThatWasMovedInIsFound()
    {
        using var lab = new BackupLab();
        lab.Write("a.txt", "a");
        lab.Record.BelongTo(7, "a/b");
        lab.StartFirst();
        await lab.UntilDone();

        lab.Write(@"moved in\b.txt", "b");
        lab.First.LookSoon();
        await BackupLab.Until(() => lab.Pushed.Count == 2, "the file in the new folder");
    }
}

public class ChangedFilesTests
{
    [Fact]
    public async Task AServersOwnFilesThatWereQueuedBeforeItNamedItsFolderAreDropped()
    {
        using var lab = new BackupLab { EndpointId = 0 };
        lab.See(lab.Write(@"Revenant\revenant.db", "the server's"));
        lab.See(lab.Write("report.docx", "mine"));
        lab.StartChanged();
        lab.Folders.LeaveOut(Path.Combine(lab.Protected, "Revenant"));
        lab.EndpointId = 7;
        await BackupLab.Until(() => lab.Changed.Waiting == 0, "the queue");
        Assert.Equal(["report.docx"], lab.Pushed.Select(p => p.Name));
    }

    [Fact]
    public async Task AChangedFileIsCopiedAndReported()
    {
        using var lab = new BackupLab();
        lab.StartChanged();
        var path = lab.Write("a.txt", "a", ageMinutes: 0);
        lab.Changed.Add(path, (FileMeasure.Measure(path, 0.9, out var written), written), previousPath: "a.tmp");
        await BackupLab.Until(() => lab.Changed.Waiting == 0, "the copy");

        var report = Assert.Single(lab.Reports.Take(5));
        Assert.Equal((path, "a.tmp", false), (report.Path, report.PreviousPath, report.Found));
        Assert.Equal(BackupLab.Hash(path), Assert.Single(lab.Pushed).Sha256);
        Assert.True(lab.Record.TryGet(path, out var copy));
        Assert.Equal(File.GetLastWriteTimeUtc(path), copy.WrittenUtc);
    }

    [Fact]
    public async Task AFileInUseIsCopiedOnceItIsFree()
    {
        using var lab = new BackupLab();
        lab.StartChanged();
        var path = Path.Combine(lab.Protected, "download.iso");
        using (var writing = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.ReadWrite))
        {
            writing.WriteByte(1);
            lab.Changed.Add(path, null);
            await Task.Delay(150, TestContext.Current.CancellationToken);
            Assert.Empty(lab.Pushed);
        }

        await BackupLab.Until(() => lab.Pushed.Count == 1, "the finished file");
        Assert.Equal(BackupLab.Hash(path), lab.Pushed.Single().Sha256);
    }

    [Fact]
    public async Task ChangesDuringAnOutageAreCopiedAfterItWithTheirLastContent()
    {
        using var lab = new BackupLab { Answers = false, Trouble = _ => PushOutcome.Unreachable };
        lab.StartChanged();
        var path = lab.Write("a.txt", "first", ageMinutes: 0);
        lab.See(path);
        await BackupLab.Until(() => lab.Changed.Problem is not null, "the reason");
        lab.Write("a.txt", "second", ageMinutes: 0);
        lab.See(path);
        lab.See(lab.Write("b.txt", "b", ageMinutes: 0));

        lab.Trouble = _ => null;
        await BackupLab.Until(() => lab.Changed.Waiting == 0, "both copies");
        Assert.Equal(2, lab.Pushed.Count);
        Assert.Contains(lab.Pushed, p => p.Name == "a.txt" && p.Sha256 == BackupLab.Hash(path));
        Assert.Null(lab.Changed.Problem);
    }

    [Fact]
    public async Task ManyFilesChangingAtOnceAreAllCopied()
    {
        using var lab = new BackupLab();
        lab.StartChanged();
        for (var i = 0; i < 300; i++)
        {
            lab.See(lab.Write($"{i}.txt", $"content {i}", ageMinutes: 0));
        }

        await BackupLab.Until(() => lab.Changed.Waiting == 0, "all copies");
        Assert.Equal(300, lab.Pushed.Select(p => p.Name).Distinct().Count());
    }

    [Fact]
    public async Task AFileThatIsGoneIsForgotten()
    {
        using var lab = new BackupLab();
        var path = lab.Write("a.txt", "a", ageMinutes: 0);
        lab.See(path);
        File.Delete(path);
        lab.StartChanged();
        await BackupLab.Until(() => lab.Changed.Waiting == 0, "giving up");
        Assert.Empty(lab.Reports.Take(5));
    }

    [Fact]
    public async Task NothingIsCopiedBeforeTheServerHasNamedThisPc()
    {
        using var lab = new BackupLab { EndpointId = 0 };
        lab.StartChanged();
        lab.See(lab.Write("a.txt", "a", ageMinutes: 0));
        await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.Equal(0, lab.Tries);

        lab.EndpointId = 7;
        await BackupLab.Until(() => lab.Pushed.Count == 1, "the copy");
    }

    [Fact]
    public async Task TheTwoLanesNeverWorkOnTheSameFile()
    {
        using var lab = new BackupLab();
        var path = lab.Write("a.txt", "a", ageMinutes: 0);
        Assert.True(lab.Changed.TryHold(path));
        lab.StartChanged();
        lab.See(path);
        await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.Empty(lab.Pushed); // the first backup has it
        Assert.False(lab.Changed.TryHold(path));

        lab.Changed.Release(path);
        await BackupLab.Until(() => lab.Pushed.Count == 1, "the copy");
    }
}

public class BackupStatusTests
{
    [Fact]
    public void ItSaysWhatIsGoingOnInWords()
    {
        var copying = new BackupStatus { State = BackupStatus.Copying, FilesTotal = 12_000, FilesStored = 3_400, BytesTotal = 9L << 30, BytesStored = 2L << 30 };
        Assert.Equal("3,400 of 12,000 files copied (2.0 GB of 9.0 GB).", copying.Describe());

        var waiting = copying with { State = BackupStatus.Waiting, Problem = "the server's backup disk is full" };
        Assert.EndsWith("Waiting: the server's backup disk is full.", waiting.Describe());

        var done = new BackupStatus { State = BackupStatus.Done, FilesTotal = 5, FilesStored = 5, BytesTotal = 2048 };
        Assert.Equal("All 5 files are backed up (2 KB).", done.Describe());

        var some = done with { FilesStored = 4, Unreadable = 1, CloudOnly = 2 };
        Assert.Equal("4 of 5 files are backed up. 1 file could not be read, probably open in a program; "
            + "tried again later. 2 files only in the cloud are not included.", some.Describe());
    }
}
