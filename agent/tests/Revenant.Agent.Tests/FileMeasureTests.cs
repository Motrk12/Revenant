using System.Security.Cryptography;
using Revenant.Agent.Communication;
using Revenant.Agent.Monitoring;
using Xunit;

namespace Revenant.Agent.Tests;

public class FileMeasureTests
{
    /// <summary>A stream that hands back at most a few bytes per read, as a network or pipe may.</summary>
    private sealed class Trickle(byte[] data) : MemoryStream(data)
    {
        public override int Read(byte[] buffer, int offset, int count) => base.Read(buffer, offset, Math.Min(count, 1000));
        public override int Read(Span<byte> buffer) => base.Read(buffer[..Math.Min(buffer.Length, 1000)]);
    }

    private static byte[] Mixed()
    {
        // Low-entropy text followed by random bytes, not a whole number of 4 KB blocks.
        var text = System.Text.Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("quarterly report ", 700)));
        return [.. text, .. RandomNumberGenerator.GetBytes(9_000)];
    }

    [Fact]
    public void StreamingGivesTheSameHashAndBlocksAsReadingTheWholeFile()
    {
        var data = Mixed();
        var measured = FileMeasure.Measure(new Trickle(data), 0.9);
        var expected = Entropy.Blocks(data, 0.9);

        Assert.Equal(Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant(), measured.Sha256);
        Assert.Equal(data.Length, measured.Size);
        Assert.Equal(expected.Blocks, measured.Write.Blocks);
        Assert.Equal(expected.HighEntropyBlocks, measured.Write.HighEntropyBlocks);
        Assert.Equal(expected.EntropySum, measured.Write.EntropySum, precision: 9);
    }

    [Fact]
    public void AnEmptyFileHasNoBlocks()
    {
        var measured = FileMeasure.Measure(new MemoryStream(), 0.9);
        Assert.Equal(0, measured.Size);
        Assert.Equal(0, measured.Write.Blocks);
        Assert.Equal(Convert.ToHexString(SHA256.HashData([])).ToLowerInvariant(), measured.Sha256);
    }

    [Fact]
    public void AFileOnDiskIsMeasuredWithoutLoadingItWhole()
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory().FullName, "big.bin");
        var data = Mixed();
        File.WriteAllBytes(path, data);
        Assert.Equal(FileMeasure.Measure(new MemoryStream(data), 0.9), FileMeasure.Measure(path, 0.9));
    }

    [Fact]
    public void AnotherProgramCanRenameAFileWhileTheAgentReadsIt()
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory().FullName, "report.docx");
        File.WriteAllText(path, "draft");

        using var reading = FileMeasure.Open(path);
        File.Move(path, path + ".bak");

        Assert.Equal('d', reading.ReadByte()); // and the agent still reads the bytes it opened
    }

    [Fact]
    public void AFileStillBeingWrittenIsNotRead()
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory().FullName, "download.iso");
        using var writing = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.ReadWrite);

        Assert.Throws<IOException>(() => FileMeasure.Open(path));
    }

    [Fact]
    public void MissedChangesFindsOnlyRecentWritesInSubfolders()
    {
        var root = Directory.CreateTempSubdirectory().FullName;
        var old = Path.Combine(root, "old.txt");
        var recent = Path.Combine(root, "sub", "recent.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(recent)!);
        File.WriteAllText(old, "a");
        File.WriteAllText(recent, "b");
        File.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddMinutes(-10));

        var found = MissedChanges.Find(root, DateTimeOffset.UtcNow.AddSeconds(-30));

        Assert.Equal([recent], found.Select(f => f.Path));
    }
}

public class RenamesTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_760_000_000);

    [Theory]
    [InlineData("new", "old", 1, true)]    // rewritten after the agent last read it
    [InlineData("new", null, 1, true)]     // never read under its old name, written a second ago
    [InlineData("same", "same", 1, false)] // already read: only the name is new
    [InlineData("new", null, 600, false)]  // an old file given a new name
    public void ARenameHidesAWriteOnlyWhenRecentContentWasNotRead(string sha256, string? lastRead, int age, bool hidden)
    {
        Assert.Equal(hidden, Renames.HidAWrite(sha256, lastRead, Now.AddSeconds(-age), Now));
    }
}

public class VaultAddressTests
{
    [Theory]
    [InlineData("http://192.168.1.149:8100", "https://192.168.1.149:8100")]   // enrolled before TLS
    [InlineData("https://192.168.1.149:8100", "https://192.168.1.149:8100")]
    [InlineData("http://127.0.0.1:8100", "http://127.0.0.1:8100")]           // same machine only
    [InlineData("http://localhost:8100", "http://localhost:8100")]
    public void AcrossTheNetworkTheVaultIsAlwaysDialledOverTls(string configured, string dialled)
    {
        Assert.Equal(dialled, VaultClient.Secure(configured));
    }

    [Fact]
    public void TheUploadRouteEncodesWindowsPaths()
    {
        var route = VaultClient.StreamRoute(3, @"C:\Users\Me\Documents\Q3 report & notes.docx", "ab12");
        Assert.Equal(
            "/v1/versions/stream?endpoint_id=3&path=C%3A%5CUsers%5CMe%5CDocuments%5CQ3%20report%20%26%20notes.docx&sha256=ab12",
            route);
    }

    [Theory]
    [InlineData(new byte[] { 0x50, 0x4B, 0x03, 0x04, 0x14, 0x00 }, "zip")] // docx, xlsx, pptx
    [InlineData(new byte[] { 0x25, 0x50, 0x44, 0x46, 0x2D, 0x31 }, "pdf")]
    [InlineData(new byte[] { 0xFF, 0xD8, 0xFF, 0xE0 }, "jpeg")]
    [InlineData(new byte[] { 0, 0, 0, 0x18, 0x66, 0x74, 0x79, 0x70 }, "mp4")]
    [InlineData(new byte[] { 0x50, 0x4B }, "")] // too short to tell
    [InlineData(new byte[] { 0x8A, 0x13, 0x77, 0x02, 0x9C, 0x41, 0xE8, 0x10 }, "")] // encrypted
    public void TheFormatIsReadFromTheFirstBytes(byte[] head, string expected)
    {
        var data = new byte[10_000];
        head.CopyTo(data, 0);
        Assert.Equal(expected, FileMeasure.Measure(new MemoryStream(head.Length < 4 ? head : data), 0.9).Format);
    }
}
