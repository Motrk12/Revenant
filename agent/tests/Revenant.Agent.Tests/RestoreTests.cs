using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Revenant.Agent.Backup;
using Revenant.Agent.Communication;
using Revenant.Agent.Execution;
using Revenant.Agent.Monitoring;
using Revenant.Agent.Security;
using Xunit;

namespace Revenant.Agent.Tests;

public class FileRestoreTests : IRestoreSource
{
    private const string Clean = "the quarterly report, as it was";
    private readonly string _folder = Directory.CreateTempSubdirectory("revenant-restore-").FullName;
    private readonly OwnWrites _own = new();
    private string _arrives = Clean;
    private string? _problem;
    private int _downloads;

    private string Work => Path.Combine(_folder, "work");

    private FileRestore Restorer()
    {
        var folders = new ProtectedFolders([_folder], Path.Combine(Path.GetTempPath(), "agent"));
        return new FileRestore(this, _own, Work, new PathGuard(folders, new FolderHistory(Path.Combine(_folder, "folders.json"), folders.Roots)));
    }

    private string Damaged => Path.Combine(_folder, "report.txt");

    public async Task<string?> DownloadAsync(int commandId, Stream to, CancellationToken ct)
    {
        _downloads++;
        await to.WriteAsync(Encoding.UTF8.GetBytes(_arrives), ct);
        return _problem;
    }

    private static string Hash(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();

    private static JsonElement Args(object args) => JsonSerializer.SerializeToElement(args);

    private Task<ExecutionResult> Restore(string path, object? args = null) =>
        Restorer().RestoreAsync(5, path, Args(args ?? new { version = 3, sha256 = Hash(Clean) }), default);

    [Fact]
    public async Task TheCleanVersionReplacesTheDamagedFile()
    {
        File.WriteAllBytes(Damaged, RandomNumberGenerator.GetBytes(50_000)); // longer than the clean one
        var result = await Restore(Damaged);

        Assert.Equal(new ExecutionResult(true, Hash(Clean)), result);
        Assert.Equal(Clean, File.ReadAllText(Damaged));
        Assert.True(_own.Is(Damaged, Hash(Clean)));
        Assert.Empty(Directory.GetFiles(Work));
    }

    [Fact]
    public async Task ADeletedFileAndItsFolderComeBack()
    {
        var path = Path.Combine(_folder, "gone", "deeper", "report.txt");
        Assert.True((await Restore(path)).Success);
        Assert.Equal(Clean, File.ReadAllText(path));
    }

    [Fact]
    public async Task SomethingElseThanTheSignedContentIsNeverWritten()
    {
        File.WriteAllText(Damaged, "damaged");
        _arrives = "not what was signed";
        Assert.False((await Restore(Damaged)).Success);
        Assert.Equal("damaged", File.ReadAllText(Damaged));
    }

    [Fact]
    public async Task ABrokenDownloadLeavesTheFileAsItIs()
    {
        File.WriteAllText(Damaged, "damaged");
        _problem = "the connection broke";
        Assert.Equal(new ExecutionResult(false, "the connection broke"), await Restore(Damaged));
        Assert.Equal("damaged", File.ReadAllText(Damaged));
    }

    [Fact]
    public async Task AFileThatIsBackAlreadyIsNotDownloaded()
    {
        File.WriteAllText(Damaged, Clean);
        Assert.Equal(new ExecutionResult(true, Hash(Clean)), await Restore(Damaged));
        Assert.Equal(0, _downloads);
    }

    [Fact]
    public async Task AFileTheUserHasSavedSinceIsLeftAlone()
    {
        File.WriteAllText(Damaged, "written anew after the attack");
        var args = new { sha256 = Hash(Clean), not_if_saved_after = DateTimeOffset.UtcNow.AddMinutes(-1) };
        Assert.Equal(new ExecutionResult(false, FileRestore.ChangedSince), await Restore(Damaged, args));

        // Saved before the attack ended, or still scrambled: it is restored.
        Assert.True((await Restore(Damaged, args with { not_if_saved_after = DateTimeOffset.UtcNow.AddMinutes(1) })).Success);
        File.WriteAllBytes(Damaged, RandomNumberGenerator.GetBytes(50_000));
        Assert.True((await Restore(Damaged, args)).Success);
    }

    [Fact]
    public async Task AWriteProtectedFileIsRestoredAndStaysProtected()
    {
        File.WriteAllText(Damaged, "damaged");
        File.SetAttributes(Damaged, FileAttributes.ReadOnly | FileAttributes.Hidden);
        Assert.True((await Restore(Damaged)).Success);
        Assert.Equal(Clean, File.ReadAllText(Damaged));
        Assert.Equal(FileAttributes.ReadOnly | FileAttributes.Hidden, File.GetAttributes(Damaged));
        File.SetAttributes(Damaged, FileAttributes.Normal);
    }

    [Fact]
    public async Task AFileInUseIsNotTouched()
    {
        File.WriteAllText(Damaged, "damaged");
        using (new FileStream(Damaged, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.False((await Restore(Damaged)).Success);
        }

        Assert.Equal("damaged", File.ReadAllText(Damaged));
    }

    [Fact]
    public async Task AnOrderFromAnOlderServerCarriesTheContentItself()
    {
        var args = new { version = 3, content_base64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(Clean)) };
        Assert.Equal(new ExecutionResult(true, Hash(Clean)), await Restore(Damaged, args));
        Assert.Equal(0, _downloads);
    }

    [Fact]
    public async Task AnOrderThatDoesNotSayWhatToRestoreIsRefused()
    {
        File.WriteAllText(Damaged, "damaged");
        Assert.False((await Restore(Damaged, new { version = 3 })).Success);
        Assert.Equal("damaged", File.ReadAllText(Damaged));
    }

    [Fact]
    public void DownloadsLeftByAPowerCutAreRemoved()
    {
        Directory.CreateDirectory(Work);
        File.WriteAllText(Path.Combine(Work, "x.part"), "half");
        Restorer().CleanUp();
        Assert.Empty(Directory.GetFiles(Work));
    }
}

public class CommandJournalTests
{
    private static VerifiedCommand Order(string target = @"C:\d\a.txt") =>
        new(1, "restore", target, Guid.NewGuid().ToString(), "", JsonSerializer.SerializeToElement(new { sha256 = "ab" }));

    [Fact]
    public void AnOrderSentAgainIsAnsweredAsTheFirstTime()
    {
        var file = Path.Combine(Directory.CreateTempSubdirectory("revenant-journal-").FullName, "done.json");
        var journal = new CommandJournal(file);
        Assert.Null(journal.ResultOf(5, Order()));
        journal.Note(5, Order(), new ExecutionResult(true, "ab"));

        foreach (var known in new[] { journal, new CommandJournal(file) }) // also after a restart
        {
            Assert.Equal(new ExecutionResult(true, "ab"), known.ResultOf(5, Order()));
            Assert.Null(known.ResultOf(6, Order()));
            Assert.Null(known.ResultOf(5, Order(@"C:\d\b.txt"))); // a server that was set up again
        }
    }

    [Fact]
    public void AnUnreadableJournalStartsEmpty()
    {
        var file = Path.Combine(Directory.CreateTempSubdirectory("revenant-journal-").FullName, "done.json");
        File.WriteAllText(file, "{ half");
        Assert.Null(new CommandJournal(file).ResultOf(5, Order()));
    }
}

public class BackupMessagesTests
{
    [Theory]
    [InlineData("""{"endpoint_id": 1, "backup_set": "a/b"}""", "a/b")]
    [InlineData("""{"endpoint_id": 1, "backup_set": null}""", null)]
    [InlineData("""{"endpoint_id": 1}""", null)] // a server from before the first backup
    [InlineData("not json", null)]
    public void TheServerSaysWhichBackupsItHas(string reply, string? set) =>
        Assert.Equal(set, BackendClient.ParseText(reply, "backup_set"));

    [Fact]
    public void OrdersInProgressAreNamedWhenAskingForNewOnes()
    {
        Assert.Equal("/api/v1/commands?wait=true", BackendClient.CommandsRoute(true, []));
        Assert.Equal("/api/v1/commands?wait=true&working=4,9", BackendClient.CommandsRoute(true, [4, 9]));
    }

    [Theory]
    [InlineData(HttpStatusCode.OK, PushOutcome.Stored)]
    [InlineData(HttpStatusCode.Created, PushOutcome.Stored)]
    [InlineData(HttpStatusCode.BadRequest, PushOutcome.Changed)]
    [InlineData(HttpStatusCode.Unauthorized, PushOutcome.Refused)]
    [InlineData(HttpStatusCode.InsufficientStorage, PushOutcome.NoRoom)]
    [InlineData(HttpStatusCode.ServiceUnavailable, PushOutcome.Unreachable)]
    [InlineData(HttpStatusCode.InternalServerError, PushOutcome.Rejected)]
    [InlineData(HttpStatusCode.UnprocessableEntity, PushOutcome.Rejected)]
    public void EveryAnswerOfTheVaultHasAMeaning(HttpStatusCode status, PushOutcome outcome) =>
        Assert.Equal(outcome, VaultClient.Judge(status).Outcome);

    [Fact]
    public void TheFirstBackupSaysThatItCanWait() =>
        Assert.EndsWith("&sha256=ab&can_wait=true", VaultClient.StreamRoute(1, "a", "ab", canWait: true));

    [Fact]
    public void AnotherProgramCanSaveAFileWhileTheAgentReadsIt()
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory().FullName, "report.docx");
        File.WriteAllText(path, "draft");
        using var reading = FileMeasure.Open(path);
        File.WriteAllText(path, "final");
        Assert.Equal("final", File.ReadAllText(path));
    }

    [Fact]
    public void OnlyScrambledOrEmptyContentIsNotOrdinary()
    {
        static bool Ordinary(byte[] data) => FileMeasure.Measure(new MemoryStream(data), 0.9).LooksOrdinary;
        Assert.True(Ordinary(Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("a letter ", 2000)))));
        Assert.True(Ordinary([0x50, 0x4B, 0x03, 0x04, .. RandomNumberGenerator.GetBytes(50_000)]));
        Assert.False(Ordinary(RandomNumberGenerator.GetBytes(50_000)));
        Assert.False(Ordinary(RandomNumberGenerator.GetBytes(8_400))); // two blocks and 208 bytes
        Assert.False(Ordinary(RandomNumberGenerator.GetBytes(2_900)));
        Assert.False(Ordinary([]));
    }
}
