using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace Revenant.Agent.Communication;

/// <summary>What became of a report that was sent.</summary>
public enum Delivery
{
    Received,

    /// <summary>Nothing gets through at the moment, whatever is in the report.</summary>
    NotNow,

    /// <summary>The server had a problem with it. That may pass, or be because of this report.</summary>
    Failed,

    /// <summary>The server does not take this report and never will.</summary>
    Refused,
}

/// <summary>
/// The reports the server has not received yet, one file each, sent again oldest first.
///
/// One that the server refuses is set aside, and one it stumbles over goes behind the others, so neither
/// holds up what comes after it. The folder cannot grow without end either: when it is full, the oldest
/// reports lose what the PC was doing then. Which files were backed up is always kept, because without
/// that the server could not give them back.
/// </summary>
public sealed class WaitingReports(string folder, long mostBytes, ILogger logger)
{
    // A slice per cycle: after a long outage hundreds are waiting, and sending them all at once kept the
    // agent from fetching its orders for minutes.
    private const int AtOnce = 25;
    private const int MostRefused = 50;

    private readonly string _refused = Path.Combine(folder, "refused");
    private readonly Dictionary<string, int> _failed = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _shortened = new(StringComparer.OrdinalIgnoreCase);
    private bool _full;

    public int Count => Directory.Exists(folder) ? Directory.EnumerateFiles(folder, "*.json").Count() : 0;

    /// <returns>False when it could not be written.</returns>
    public bool Add(EventBatch batch)
    {
        try
        {
            Directory.CreateDirectory(folder);
            Write(Path.Combine(folder, $"{Guid.NewGuid():N}.json"), batch);
            MakeRoom();
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning("a report could not be kept for later: {Reason}", ex.Message);
            return false;
        }
    }

    /// <summary>Send some of them, as long as the server takes them.</summary>
    public async Task SendAsync(Func<EventBatch, CancellationToken, Task<Delivery>> send, CancellationToken ct)
    {
        foreach (var file in OldestFirst().OrderBy(f => _failed.GetValueOrDefault(f.FullName)).Take(AtOnce).ToList())
        {
            try
            {
                if (Read(file) is not { } batch)
                {
                    SetAside(file, "it cannot be read");
                    continue;
                }

                switch (await send(batch, ct))
                {
                    case Delivery.Received:
                        file.Delete();
                        _failed.Remove(file.FullName);
                        break;
                    case Delivery.Refused:
                        SetAside(file, "the server does not take it");
                        break;
                    case Delivery.Failed:
                        _failed[file.FullName] = _failed.GetValueOrDefault(file.FullName) + 1;
                        break;
                    default:
                        return;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                logger.LogWarning("a waiting report is left for later: {Reason}", ex.Message);
            }
        }
    }

    private IEnumerable<FileInfo> OldestFirst() =>
        Directory.Exists(folder) ? new DirectoryInfo(folder).GetFiles("*.json").OrderBy(f => f.LastWriteTimeUtc) : [];

    private static EventBatch? Read(FileInfo file)
    {
        try
        {
            var batch = JsonSerializer.Deserialize<EventBatch>(File.ReadAllText(file.FullName));
            if (batch is not null)
            {
                // From an agent before captured_at existed: the file's own time is when.
                batch.CapturedAt ??= new DateTimeOffset(file.LastWriteTimeUtc, TimeSpan.Zero);
            }

            return batch;
        }
        catch (JsonException)
        {
            return null; // cut off, when the PC lost its power
        }
    }

    private static void Write(string path, EventBatch batch)
    {
        File.WriteAllText(path + ".tmp", JsonSerializer.Serialize(batch));
        File.Move(path + ".tmp", path, overwrite: true);
    }

    private void SetAside(FileInfo file, string why)
    {
        logger.LogError("a report from {Time} is set aside in {Folder}: {Why}", file.LastWriteTime, _refused, why);
        _failed.Remove(file.FullName);
        Directory.CreateDirectory(_refused);
        file.MoveTo(Path.Combine(_refused, file.Name), overwrite: true);
        foreach (var old in new DirectoryInfo(_refused).GetFiles().OrderByDescending(f => f.LastWriteTimeUtc).Skip(MostRefused))
        {
            old.Delete();
        }
    }

    private void MakeRoom()
    {
        var files = OldestFirst().ToList();
        var bytes = files.Sum(f => f.Length);
        if (bytes <= mostBytes)
        {
            _full = false;
            return;
        }

        if (!_full)
        {
            _full = true;
            logger.LogWarning(
                "{Count} reports wait for the server and take {Size} MB; the oldest are shortened to what was backed up",
                files.Count, bytes / 1_000_000);
        }

        // A little more than needed, so that this is not done again for the next one.
        foreach (var file in files.Where(f => !_shortened.Contains(f.FullName)))
        {
            if (bytes <= mostBytes * 9 / 10)
            {
                return;
            }

            bytes -= file.Length - Shorten(file);
        }
    }

    /// <returns>How long the file is now.</returns>
    private long Shorten(FileInfo file)
    {
        var batch = Read(file);
        batch?.Events.RemoveAll(e => e.Type != "file_version");
        batch?.Features.Clear();
        if (batch is null || (batch.Events.Count == 0 && batch.Found.Count == 0))
        {
            file.Delete();
            return 0;
        }

        var time = file.LastWriteTimeUtc;
        Write(file.FullName, batch);
        File.SetLastWriteTimeUtc(file.FullName, time); // it keeps its place
        _shortened.Add(file.FullName);
        return new FileInfo(file.FullName).Length;
    }
}
