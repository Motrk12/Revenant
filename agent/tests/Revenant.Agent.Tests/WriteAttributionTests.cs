using System.Text.Json;
using Revenant.Agent.Execution;
using Revenant.Agent.Monitoring;
using Xunit;

namespace Revenant.Agent.Tests;

public class WriteAttributionTests
{
    private const int Self = 900;
    private static readonly DateTimeOffset T0 = DateTimeOffset.FromUnixTimeSeconds(1_760_000_000);
    private static readonly DateTimeOffset EarlyStart = T0.AddHours(-2);

    private static ProcessWriteSample P(int pid, string image, ulong written, DateTimeOffset? started = null) =>
        new(pid, image, $"C:/Users/me/{image}", started ?? EarlyStart, written);

    private static WriteAttribution Window() => new(TimeSpan.FromSeconds(30), Self);

    [Fact]
    public void NamesTheProcessThatWroteTheMostInTheWindowNotTheNewestOne()
    {
        var w = Window();
        w.Add(T0, [P(10, "encryptor.exe", 1_000), P(20, "dllhost.exe", 50_000)]);
        // The encryptor writes 40 MB; a Windows helper that started a moment ago writes a little.
        w.Add(T0.AddSeconds(5), [P(10, "encryptor.exe", 40_001_000), P(20, "dllhost.exe", 60_000),
                                 P(30, "backgroundTaskHost.exe", 2_000, T0.AddSeconds(4))]);

        var suspect = w.Suspect();
        Assert.NotNull(suspect);
        Assert.Equal(10, suspect!.Pid);
        Assert.Equal("encryptor.exe", suspect.Image);
        Assert.Equal(40_000_000UL, suspect.WriteBytes);
    }

    [Fact]
    public void AProgramThatAlwaysWritesIsNotBlamedForASmallBurst()
    {
        var w = Window();
        w.Add(T0, [P(20, "browser.exe", 1_000_000)]);
        w.Add(T0.AddSeconds(10), [P(20, "browser.exe", 1_200_000)]); // 20 KB/s, as always
        w.Add(T0.AddSeconds(15), [P(20, "browser.exe", 1_305_000), P(10, "encryptor.exe", 62_000, T0.AddSeconds(11))]);

        Assert.Equal(10, w.Suspect(T0.AddSeconds(11), 60_000)!.Pid);
    }

    [Fact]
    public void NobodyIsNamedWhileTwoProgramsAreAboutEquallyLikely()
    {
        var w = Window();
        w.Add(T0, [P(10, "encryptor.exe", 0), P(20, "editor.exe", 0)]);
        w.Add(T0.AddSeconds(5), [P(10, "encryptor.exe", 60_000), P(20, "editor.exe", 70_000)]);
        Assert.Null(w.Suspect(T0, 60_000));

        // Five seconds later the evidence is clear.
        w.Add(T0.AddSeconds(10), [P(10, "encryptor.exe", 220_000), P(20, "editor.exe", 72_000)]);
        Assert.Equal(10, w.Suspect(T0, 220_000)!.Pid);
    }

    [Fact]
    public void AnAttackerThatWasAlreadyEncryptingOtherFoldersIsStillNamed()
    {
        var w = Window();
        w.Add(T0, [P(10, "encryptor.exe", 0), P(20, "editor.exe", 0)]);
        w.Add(T0.AddSeconds(5), [P(10, "encryptor.exe", 20_000_000), P(20, "editor.exe", 10_000)]);
        w.Add(T0.AddSeconds(10), [P(10, "encryptor.exe", 40_000_000), P(20, "editor.exe", 20_000)]);

        var suspect = w.Suspect(T0.AddSeconds(5), 20_000_000);
        Assert.Equal(10, suspect!.Pid);
        Assert.Equal(20_000_000UL, suspect.WriteBytes);
    }

    [Fact]
    public void WhatOtherProgramsWroteBeforeTheFilesBeganToChangeDoesNotCount()
    {
        var w = Window();
        w.Add(T0, [P(10, "encryptor.exe", 0), P(20, "editor.exe", 0)]);
        w.Add(T0.AddSeconds(5), [P(10, "encryptor.exe", 0), P(20, "editor.exe", 80_000_000)]);
        w.Add(T0.AddSeconds(10), [P(10, "encryptor.exe", 20_000_000), P(20, "editor.exe", 81_000_000)]);

        Assert.Equal(20, w.Suspect()!.Pid);
        Assert.Equal(10, w.Suspect(since: T0.AddSeconds(6))!.Pid);
    }

    [Fact]
    public void NamesNobodyWhenNoProcessWroteEnoughToBeTheWriter()
    {
        // The encryptor started and finished between two snapshots; only bystanders are left to name.
        var w = Window();
        w.Add(T0, [P(20, "editor.exe", 0)]);
        w.Add(T0.AddSeconds(5), [P(20, "editor.exe", 100_000)]);

        Assert.Null(w.Suspect(since: T0.AddSeconds(2), bytesInFolders: 50_000_000));
    }

    [Fact]
    public void AnAttackerThatHasExitedIsNotReplacedByWhoeverIsStillWriting()
    {
        var w = Window();
        w.Add(T0, [P(20, "editor.exe", 0)]);
        w.Add(T0.AddSeconds(5), [P(20, "editor.exe", 1_000_000), P(10, "encryptor.exe", 8_000_000, T0.AddSeconds(1))]);
        w.Add(T0.AddSeconds(10), [P(20, "editor.exe", 5_200_000)]); // the encryptor has finished and is gone

        Assert.Equal(10, w.Suspect(T0.AddSeconds(1), 10_000_000)!.Pid);
        // As much from both: nobody, rather than the one that happens to be still there.
        w.Add(T0.AddSeconds(15), [P(20, "editor.exe", 9_000_000)]);
        Assert.Null(w.Suspect(T0.AddSeconds(1), 10_000_000));
    }

    [Fact]
    public void NeverNamesTheAgentItself()
    {
        // The agent uploads every changed file to the vault, so it is always a heavy writer.
        var w = Window();
        w.Add(T0, [P(Self, "Revenant.Agent.exe", 0), P(10, "encryptor.exe", 0)]);
        w.Add(T0.AddSeconds(5), [P(Self, "Revenant.Agent.exe", 900_000_000), P(10, "encryptor.exe", 5_000)]);

        Assert.Equal(10, w.Suspect()!.Pid);
    }

    [Fact]
    public void AProcessStartedInsideTheWindowCountsEverythingItWrote()
    {
        var w = Window();
        w.Add(T0, [P(10, "notepad.exe", 100)]);
        w.Add(T0.AddSeconds(5), [P(10, "notepad.exe", 200), P(40, "encryptor.exe", 3_000_000, T0.AddSeconds(2))]);

        var suspect = w.Suspect()!;
        Assert.Equal(40, suspect.Pid);
        Assert.Equal(3_000_000UL, suspect.WriteBytes);
    }

    [Fact]
    public void AReusedPidIsNotCreditedWithTheOldProcessesBaseline()
    {
        // pid 10 was notepad at the baseline; now it is a new process that has written 500 bytes.
        var w = Window();
        w.Add(T0, [P(10, "notepad.exe", 90_000_000)]);
        w.Add(T0.AddSeconds(5), [P(10, "encryptor.exe", 500, T0.AddSeconds(3))]);

        var suspect = w.Suspect()!;
        Assert.Equal("encryptor.exe", suspect.Image);
        Assert.Equal(500UL, suspect.WriteBytes);
    }

    [Fact]
    public void MeasuresFromTheWindowStartAndForgetsOlderSnapshots()
    {
        var w = Window();
        w.Add(T0, [P(10, "backup.exe", 0), P(20, "encryptor.exe", 0)]);
        w.Add(T0.AddSeconds(10), [P(10, "backup.exe", 80_000_000), P(20, "encryptor.exe", 0)]);   // a backup ran earlier
        w.Add(T0.AddSeconds(45), [P(10, "backup.exe", 80_000_000), P(20, "encryptor.exe", 1_000)]);
        w.Add(T0.AddSeconds(50), [P(10, "backup.exe", 80_000_000), P(20, "encryptor.exe", 9_000_000)]);

        // The window is 20..50 s: the backup's writes at 10 s are outside it.
        Assert.Equal(20, w.Suspect()!.Pid);
    }

    [Fact]
    public void ReadsRealProcessesOnWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // the SDK container is Linux: there is nothing to read there
        }

        var all = ProcessIo.Snapshot();
        var me = Assert.Single(all, s => s.Pid == Environment.ProcessId);
        Assert.False(string.IsNullOrEmpty(me.Path));
        Assert.EndsWith(".exe", me.Image, StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(me.StartedAt);
        Assert.True(all.Count > 10, $"only {all.Count} processes readable");
    }

    [Fact]
    public void NeedsTwoSnapshotsAndSomeWritesToNameAnyone()
    {
        var w = Window();
        Assert.Null(w.Suspect());
        w.Add(T0, [P(10, "encryptor.exe", 5_000)]);
        Assert.Null(w.Suspect());
        w.Add(T0.AddSeconds(5), [P(10, "encryptor.exe", 5_000)]);
        Assert.Null(w.Suspect()); // nobody wrote anything new
    }
}

public class ProcessIdentityTests
{
    private static JsonElement Args(string json) => JsonDocument.Parse(json).RootElement.Clone();

    private static readonly DateTimeOffset Started = DateTimeOffset.Parse("2026-10-16T15:00:40Z");

    [Fact]
    public void TheMeantProcessPasses()
    {
        var args = Args("""{"image":"encryptor.exe","started_at":"2026-10-16T15:00:40+00:00"}""");
        Assert.Null(ProcessIdentity.Mismatch(args, "encryptor", Started.AddMilliseconds(300)));
    }

    [Fact]
    public void APidNowHeldByAnotherProgramIsRefused()
    {
        var args = Args("""{"image":"encryptor.exe"}""");
        Assert.Contains("notepad", ProcessIdentity.Mismatch(args, "notepad", Started));
    }

    [Fact]
    public void TheSameNameStartedLaterIsRefused()
    {
        var args = Args("""{"image":"encryptor.exe","started_at":"2026-10-16T15:00:40+00:00"}""");
        Assert.Contains("reused", ProcessIdentity.Mismatch(args, "encryptor", Started.AddMinutes(3)));
    }

    [Fact]
    public void ACommandWithoutAGuardStillWorks()
    {
        Assert.Null(ProcessIdentity.Mismatch(default, "anything", null));
        Assert.Null(ProcessIdentity.Mismatch(Args("{}"), "anything", null));
    }

    [Fact]
    public void WindowsSystemFilesAreNeverQuarantined()
    {
        Assert.True(ProcessIdentity.IsSystemFile(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", @"C:\Windows"));
        Assert.True(ProcessIdentity.IsSystemFile(@"c:\windows\SYSTEM32\cmd.exe", @"C:\Windows\"));
        Assert.False(ProcessIdentity.IsSystemFile(@"C:\Users\me\Downloads\encryptor.exe", @"C:\Windows"));
        Assert.False(ProcessIdentity.IsSystemFile(@"C:\WindowsApps\x.exe", @"C:\Windows"));
        Assert.False(ProcessIdentity.IsSystemFile("encryptor.exe", @"C:\Windows")); // a bare name: not a system path
    }

    [Fact]
    public void InstalledProgramsAreNeverQuarantined()
    {
        string[] installed = [@"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)"];
        Assert.True(ProcessIdentity.IsUnderAny(@"C:\Program Files\Docker\Docker\resources\bin\docker.exe", installed));
        Assert.True(ProcessIdentity.IsUnderAny(@"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe", installed));
        Assert.False(ProcessIdentity.IsUnderAny(@"C:\Users\karim\Downloads\encryptor.exe", installed));
        Assert.False(ProcessIdentity.IsUnderAny(@"C:\Program Files Evil\x.exe", installed)); // a look-alike folder
        Assert.False(ProcessIdentity.IsUnderAny(@"C:\Users\karim\AppData\Local\Temp\a.exe", ["", null!])); // no roots known
    }
}
