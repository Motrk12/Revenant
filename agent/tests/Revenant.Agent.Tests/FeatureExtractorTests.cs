using Revenant.Agent.Monitoring;
using Xunit;

namespace Revenant.Agent.Tests;

public class FeatureExtractorTests
{
    private readonly FeatureExtractor _extractor = new();

    private static FileChange Write(string path, double entropy) =>
        new(FileChangeKind.Modified, path, DateTimeOffset.UtcNow, 1024, entropy);

    [Fact]
    public void ComputesRatesPerSecond()
    {
        var changes = new[]
        {
            Write("a.docx", 0.2),
            Write("b.xlsx", 0.3),
            new FileChange(FileChangeKind.Renamed, "c.docx", DateTimeOffset.UtcNow),
            new FileChange(FileChangeKind.Deleted, "d.pdf", DateTimeOffset.UtcNow),
        };

        var f = _extractor.Extract(changes, [], windowSeconds: 10);

        Assert.Equal(0.2, f.WriteRatePerSecond, 3);   // 2 writes / 10s
        Assert.Equal(0.1, f.RenameRatePerSecond, 3);  // 1 rename / 10s
        Assert.Equal(0.1, f.DeleteRatePerSecond, 3);  // 1 delete / 10s
        Assert.Equal(3, f.DistinctExtensions);        // .docx, .xlsx, .pdf
    }

    [Fact]
    public void FlagsMassHighEntropyRewrites()
    {
        // Many files rewritten with near-random content in a short window = ransomware signature.
        var changes = Enumerable.Range(0, 50)
            .Select(i => Write($"file{i}.docx", 0.98))
            .ToArray();

        var f = _extractor.Extract(changes, [], windowSeconds: 5);

        Assert.Equal(10.0, f.WriteRatePerSecond, 3);   // 50 / 5s
        Assert.True(f.MeanWriteEntropy > 0.95);
        Assert.Equal(1.0, f.HighEntropyWriteRatio, 3); // all writes are high-entropy
    }

    [Fact]
    public void LowEntropyEditsAreNotFlaggedHighEntropy()
    {
        var changes = new[] { Write("notes.txt", 0.3), Write("memo.txt", 0.25) };
        var f = _extractor.Extract(changes, [], windowSeconds: 10);
        Assert.Equal(0.0, f.HighEntropyWriteRatio, 3);
        Assert.False(f.RecoveryInhibitObserved);
    }

    [Theory]
    [InlineData("vssadmin delete shadows /all /quiet", true)]
    [InlineData("C:\\Windows\\System32\\wbadmin.exe delete catalog -quiet", true)]
    [InlineData("wmic shadowcopy delete", true)]
    [InlineData("notepad.exe report.docx", false)]
    public void DetectsRecoveryInhibitCommands(string commandLine, bool expected)
    {
        var f = _extractor.Extract([], [commandLine], windowSeconds: 10);
        Assert.Equal(expected, f.RecoveryInhibitObserved);
    }

    [Fact]
    public void RejectsNonPositiveWindow()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => _extractor.Extract([], [], 0));
    }
}
