using System.Security.Cryptography;

namespace Revenant.Agent.Monitoring;

/// <summary>A file's SHA-256, length, write profile (4 KB blocks with their entropy) and format.</summary>
public readonly record struct FileMeasurement(string Sha256, long Size, WriteProfile Write, string Format = "")
{
    /// <summary>The share of its 4 KB blocks that look random. Lets the server tell an attacker's
    /// encrypted output from a clean version. A few last bytes, too short to look random even when
    /// they are, are left out: a small file with every full block encrypted is encrypted.</summary>
    public double HighEntropyRatio { get; init; }

    /// <summary>Whether this is what a person's file looks like: something in it, and either readable or
    /// of a known format. The server judges the same way (recovery.looks_encrypted).</summary>
    public bool LooksOrdinary => Size > 0 && (Format.Length > 0 || HighEntropyRatio < 0.9);
}

/// <summary>
/// Measures a file in one streaming pass: the SHA-256 for the vault and duplicate check, and the
/// per-block entropy the behaviour model needs, reading 4 KB at a time. Memory use is one block no
/// matter how large the file is; reading the whole file into memory cost as much RAM as the file.
/// The blocks are exactly <see cref="Entropy.BlockSize"/> bytes (the last one may be shorter), so
/// the profile is identical to <see cref="Entropy.Blocks"/> over the same bytes.
/// </summary>
public static class FileMeasure
{
    // Fewer random bytes than this do not contain every byte value equally often.
    private const int LongEnoughToTell = 1024;

    /// <summary>
    /// Opens a protected file for reading without getting in its owner's way: while the agent hashes
    /// or uploads it, other programs can still save, rename or delete it. Uploading a large file
    /// takes minutes, and nobody wants to be told that their document is in use. What was read in
    /// two halves is never stored: the vault compares the bytes with the hash measured before.
    /// A file another program has open for writing at this moment is refused, so a half-written file
    /// is not backed up; it is tried again.
    /// </summary>
    public static FileStream Open(string path, FileOptions options = FileOptions.None)
    {
        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, bufferSize: 0))
        {
            // nobody is writing to it
        }

        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 64 * 1024, options | FileOptions.SequentialScan);
    }

    public static FileMeasurement Measure(string path, double highThreshold) =>
        Measure(path, highThreshold, out _);

    /// <param name="writtenUtc">When the file had last been written before it was read. If it changes
    /// meanwhile, this no longer matches the file, which is then looked at again.</param>
    public static FileMeasurement Measure(string path, double highThreshold, out DateTime writtenUtc)
    {
        using var stream = Open(path);
        writtenUtc = File.GetLastWriteTimeUtc(stream.SafeFileHandle);
        return Measure(stream, highThreshold);
    }

    public static FileMeasurement Measure(Stream stream, double highThreshold)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var block = new byte[Entropy.BlockSize];
        int blocks = 0, high = 0, tail = 0, highTail = 0;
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
                if (read < LongEnoughToTell && blocks > 1)
                {
                    (tail, highTail) = (1, e >= highThreshold ? 1 : 0);
                }

                break; // the short final block
            }
        }

        return new FileMeasurement(
            Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant(),
            size,
            new WriteProfile(blocks, sum, high),
            format)
        {
            HighEntropyRatio = blocks > 0 ? Math.Round((double)(high - highTail) / (blocks - tail), 3) : 0.0,
        };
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
