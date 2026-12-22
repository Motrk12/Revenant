using System.Security.Cryptography;

namespace Revenant.Agent.Monitoring;

/// <summary>A file's SHA-256, length, write profile (4 KB blocks with their entropy) and format.</summary>
public readonly record struct FileMeasurement(string Sha256, long Size, WriteProfile Write, string Format = "");

/// <summary>
/// Measures a file in one streaming pass: the SHA-256 for the vault and duplicate check, and the
/// per-block entropy the behaviour model needs, reading 4 KB at a time. Memory use is one block no
/// matter how large the file is; reading the whole file into memory cost as much RAM as the file.
/// The blocks are exactly <see cref="Entropy.BlockSize"/> bytes (the last one may be shorter), so
/// the profile is identical to <see cref="Entropy.Blocks"/> over the same bytes.
/// </summary>
public static class FileMeasure
{
    /// <summary>
    /// Opens a protected file for reading without getting in its owner's way: while the agent hashes
    /// or uploads it, other programs can still rename or delete it. Many programs save by writing a
    /// temporary file and renaming it over the original, which failed while the agent held it open.
    /// A file another program still has open for writing stays unreadable, so a half-written file is
    /// not backed up; its next change event is.
    /// </summary>
    public static FileStream Open(string path, FileOptions options = FileOptions.None) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete,
            bufferSize: 64 * 1024, options | FileOptions.SequentialScan);

    public static FileMeasurement Measure(string path, double highThreshold)
    {
        using var stream = Open(path);
        return Measure(stream, highThreshold);
    }

    public static FileMeasurement Measure(Stream stream, double highThreshold)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var block = new byte[Entropy.BlockSize];
        int blocks = 0, high = 0;
        double sum = 0.0;
        var format = "";
        long size = 0;
        while (true)
        {
            // Fill a whole block before measuring it: a stream may return fewer bytes per read.
            var read = stream.ReadAtLeast(block, block.Length, throwOnEndOfStream: false);
            if (read == 0)
            {
                break;
            }

            var data = block.AsSpan(0, read);
            hash.AppendData(data);
            if (blocks == 0)
            {
                format = FileFormat.Of(data);
            }

            size += read;
            var e = Entropy.Normalised(data);
            blocks++;
            sum += e;
            if (e >= highThreshold)
            {
                high++;
            }

            if (read < block.Length)
            {
                break; // the short final block
            }
        }

        return new FileMeasurement(
            Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant(),
            size,
            new WriteProfile(blocks, sum, high),
            format);
    }
}

/// <summary>
/// Finds files written recently under a folder. Used after the file watcher reports that it lost
/// events (its notification buffer overflowed during a burst): the files changed in that span are
/// found by their last-write time instead.
/// </summary>
public static class MissedChanges
{
    public static List<(string Path, DateTimeOffset WrittenAt)> Find(string folder, DateTimeOffset since)
    {
        var found = new List<(string, DateTimeOffset)>();
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true };
        foreach (var path in Directory.EnumerateFiles(folder, "*", options))
        {
            DateTimeOffset written;
            try
            {
                written = new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            if (written >= since)
            {
                found.Add((path, written));
            }
        }

        found.Sort((a, b) => a.Item2.CompareTo(b.Item2));
        return found;
    }
}
