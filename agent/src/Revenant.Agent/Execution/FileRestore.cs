using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Revenant.Agent.Monitoring;

namespace Revenant.Agent.Execution;

/// <summary>Where the content of a restore comes from: the server, or a stand-in in the tests.</summary>
public interface IRestoreSource
{
    /// <summary>Write the content that order <paramref name="commandId"/> is about to
    /// <paramref name="to"/>. Returns why not, or null when all of it arrived.</summary>
    Task<string?> DownloadAsync(int commandId, Stream to, CancellationToken ct);
}

/// <summary>What the agent itself wrote into the protected folders, so it does not take its own
/// repairs for somebody rewriting files.</summary>
public sealed class OwnWrites
{
    private static readonly TimeSpan Remember = TimeSpan.FromMinutes(2);
    private readonly ConcurrentDictionary<string, (string Sha256, DateTimeOffset At)> _written = new(StringComparer.OrdinalIgnoreCase);

    public void Note(string path, string sha256)
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var old in _written.Where(w => now - w.Value.At > Remember))
        {
            _written.TryRemove(old);
        }

        _written[path] = (sha256, now);
    }

    public bool Is(string path, string sha256) =>
        _written.TryGetValue(path, out var own) && own.Sha256 == sha256 && DateTimeOffset.UtcNow - own.At <= Remember;
}

/// <summary>
/// Carries out a restore: gets the clean content, checks it against the SHA-256 in the signed order and
/// only then replaces what is in the file. The file keeps its permissions, and nothing of it is lost
/// when the download fails or the disk is full. The answer is the hash of what is on the disk
/// afterwards, which the server compares with the clean version's.
/// </summary>
public sealed class FileRestore(IRestoreSource source, OwnWrites own, string workFolder, PathGuard paths)
{
    /// <summary>The answer when the file was saved after the attack and is left alone.</summary>
    public const string ChangedSince = "changed_since";

    /// <summary>Remove downloads that a power cut left behind.</summary>
    public void CleanUp()
    {
        try
        {
            foreach (var left in Directory.Exists(workFolder) ? Directory.GetFiles(workFolder, "*.part") : [])
            {
                File.Delete(left);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // they only take up room
        }
    }

    public async Task<ExecutionResult> RestoreAsync(int commandId, string path, JsonElement args, CancellationToken ct)
    {
        var clean = Text(args, "sha256")?.ToLowerInvariant();
        var inside = Text(args, "content_base64"); // a server from before the agent could download
        if (args.ValueKind != JsonValueKind.Object || (clean is null && inside is null))
        {
            return new ExecutionResult(false, "the order does not say what to restore");
        }

        try
        {
            if (paths.WhyNot(path) is { } refused) // before anything is downloaded for it
            {
                return new ExecutionResult(false, refused);
            }

            path = Path.GetFullPath(path);
            if (File.Exists(path))
            {
                var now = FileMeasure.Measure(path, BehaviourSequence.HighEntropyThreshold, out var writtenUtc);
                if (now.Sha256 == clean)
                {
                    return new ExecutionResult(true, now.Sha256); // it is back already
                }

                if (SavedAfter(args) is { } limit && writtenUtc > limit && now.LooksOrdinary)
                {
                    return new ExecutionResult(false, ChangedSince);
                }
            }

            Directory.CreateDirectory(workFolder);
            var arrived = Path.Combine(workFolder, $"{Guid.NewGuid():N}.part");
            await using var content = new FileStream(arrived, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None,
                64 * 1024, FileOptions.Asynchronous | FileOptions.DeleteOnClose);
            if (inside is not null)
            {
                await content.WriteAsync(Convert.FromBase64String(inside), ct);
            }
            else if (await source.DownloadAsync(commandId, content, ct) is { } problem)
            {
                return new ExecutionResult(false, problem);
            }

            content.Position = 0;
            var sha256 = Hash(content);
            if (clean is not null && sha256 != clean)
            {
                return new ExecutionResult(false, "what arrived is not the clean version, so the file was left as it is");
            }

            content.Position = 0;
            using var file = paths.Hold(path, create: true, out var why);
            if (file is null)
            {
                return new ExecutionResult(false, why!);
            }

            own.Note(path, sha256);
            await ReplaceAsync(file, content, ct);

            // Read back from the disk, not from what was sent: the hash is the proof of the repair.
            await using var written = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return new ExecutionResult(true, Hash(written));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException)
        {
            return new ExecutionResult(false, ex.Message);
        }
    }

    /// <summary>Put new content into a file. It is opened first, so one that is in use is not touched,
    /// and brought to its new length before a byte of it changes, so a full disk is noticed in time.</summary>
    private static async Task ReplaceAsync(HeldFile target, FileStream content, CancellationToken ct)
    {
        var path = target.Path;
        var attributes = File.Exists(path) ? File.GetAttributes(path) : FileAttributes.Normal;
        var writeProtected = (attributes & FileAttributes.ReadOnly) != 0;
        if (writeProtected)
        {
            File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly);
        }

        try
        {
            await using var file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None,
                64 * 1024, FileOptions.Asynchronous);
            if (!target.Is(file.SafeFileHandle))
            {
                throw new IOException($"refused: {path} was replaced by a link just now");
            }

            if (file.Length < content.Length)
            {
                file.SetLength(content.Length);
            }

            await content.CopyToAsync(file, ct);
            file.SetLength(content.Length);
            file.Flush(flushToDisk: true);
        }
        finally
        {
            if (writeProtected)
            {
                File.SetAttributes(path, attributes);
            }
        }
    }

    private static DateTime? SavedAfter(JsonElement args) =>
        DateTimeOffset.TryParse(Text(args, "not_if_saved_after"), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal, out var limit)
            ? limit.UtcDateTime
            : null;

    private static string? Text(JsonElement args, string name) =>
        args.ValueKind == JsonValueKind.Object && args.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static string Hash(Stream stream) => Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
}
