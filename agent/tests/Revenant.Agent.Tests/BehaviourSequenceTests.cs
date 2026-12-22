using Revenant.Agent.Monitoring;
using Xunit;

namespace Revenant.Agent.Tests;

public class BehaviourSequenceTests
{
    // Seconds are counted from here; "now" in the middle of second 30 makes seconds 0..29 the window.
    private static readonly DateTimeOffset Base = DateTimeOffset.FromUnixTimeSeconds(1_760_000_000);
    private static readonly DateTimeOffset Now = Base.AddSeconds(30.5);

    private static FileChange Write(int second, int blocks, double entropySum, int high) =>
        new(FileChangeKind.Modified, $"C:/ProtectedData/f{second}.txt", Base.AddSeconds(second),
            blocks * 4096L, new WriteProfile(blocks, entropySum, high));

    [Fact]
    public void SplitsWritesInto4KbBlocksWithTheirOwnEntropy()
    {
        var random = new byte[10_000];
        new Random(7).NextBytes(random);
        var profile = Entropy.Blocks(random, BehaviourSequence.HighEntropyThreshold);
        Assert.Equal(3, profile.Blocks); // 4096 + 4096 + 1808
        Assert.Equal(3, profile.HighEntropyBlocks);

        var zeros = Entropy.Blocks(new byte[4096], BehaviourSequence.HighEntropyThreshold);
        Assert.Equal(new WriteProfile(1, 0.0, 0), zeros);
        Assert.Equal(default, Entropy.Blocks([], BehaviourSequence.HighEntropyThreshold));
    }

    [Fact]
    public void ProducesThirtyStepsOfTheModelsFourFeatures()
    {
        var sequence = new BehaviourSequence(minActivity: 0); // the arithmetic alone
        sequence.Add([Write(29, blocks: 2, entropySum: 1.6, high: 1), Write(29, 1, 0.8, 1)]);

        var rows = sequence.Snapshot(Now);

        Assert.NotNull(rows);
        Assert.Equal(30, rows.Length);
        Assert.All(rows, r => Assert.Equal(4, r.Length));
        var last = rows[29]; // second 29 is the newest complete one
        Assert.Equal(Math.Log(1 + 3), last[0], 9);        // write_ops_log: 3 blocks
        Assert.Equal(Math.Log(1 + 3 * 4096), last[1], 9); // write_bytes_log: 3 whole blocks
        Assert.Equal(0.8, last[2], 9);                    // mean_write_entropy: 2.4 / 3
        Assert.Equal(2.0 / 3.0, last[3], 9);              // high_entropy_write_ratio
        Assert.All(rows[..29], r => Assert.Equal(new double[4], r));
    }

    [Fact]
    public void IdleWindowGivesNoSample()
    {
        // Training skipped idle sequences, so the model has nothing to say about one.
        Assert.Null(new BehaviourSequence(minActivity: 0).Snapshot(Now));
    }

    [Fact]
    public void NearlyIdleWindowGivesNoSampleButSustainedWritingDoes()
    {
        // One text save: far quieter than anything the model learned from.
        var save = new BehaviourSequence();
        save.Add([Write(12, blocks: 1, entropySum: 0.6, high: 0)]);
        Assert.Null(save.Snapshot(Now));

        // The simulator: ~8 files of 64 KB random bytes a second, for 10 seconds.
        var attack = new BehaviourSequence();
        attack.Add(Enumerable.Range(0, 10).Select(s => Write(s, blocks: 128, entropySum: 127.0, high: 128)));
        var rows = attack.Snapshot(Now);
        Assert.NotNull(rows);
        Assert.True(rows.Average(r => r[0]) >= BehaviourSequence.MinActivity);
    }

    [Fact]
    public void RenamesDeletesAndUnreadableWritesCarryNoBlocks()
    {
        var sequence = new BehaviourSequence(minActivity: 0);
        var at = Base.AddSeconds(10);
        sequence.Add([
            new FileChange(FileChangeKind.Renamed, "a.locked", at),
            new FileChange(FileChangeKind.Deleted, "b.txt", at),
            new FileChange(FileChangeKind.Modified, "locked.docx", at), // could not be read
        ]);
        Assert.Null(sequence.Snapshot(Now));
    }

    [Fact]
    public void ARenameThatHidAWriteCountsLikeTheWrite()
    {
        var sequence = new BehaviourSequence(minActivity: 0);
        sequence.Add([new FileChange(FileChangeKind.Renamed, "a.txt.locked", Base.AddSeconds(29), 8192,
            new WriteProfile(2, 2.0, 2), PreviousPath: "a.txt")]);
        Assert.Equal(Math.Log(1 + 2), sequence.Snapshot(Now)![29][0], 9);
    }

    [Fact]
    public void ReportsWhenTheWritesInTheWindowBeganAndHowManyBytesTheyWere()
    {
        var sequence = new BehaviourSequence();
        Assert.Null(sequence.Writes(Now));
        sequence.Add([Write(20, 2, 1.0, 0), Write(25, 3, 1.0, 0), Write(-5, 9, 1.0, 0)]);
        Assert.Equal((Base.AddSeconds(20), 5 * 4096L), sequence.Writes(Now));
    }

    [Fact]
    public void OnlyTheLastThirtyCompleteSecondsCount()
    {
        var sequence = new BehaviourSequence(minActivity: 0);
        sequence.Add([Write(-1, 4, 2.0, 0), Write(30, 4, 2.0, 0)]); // too old / still filling
        Assert.Null(sequence.Snapshot(Now));

        // The write in second 30 belongs to the next window once that second is complete.
        var later = sequence.Snapshot(Now.AddSeconds(1));
        Assert.NotNull(later);
        Assert.Equal(Math.Log(1 + 4), later[29][0], 9);
    }
}
