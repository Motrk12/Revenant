using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;

namespace Revenant.Agent.Backup;

/// <summary>What a file looked like when its content was stored: enough to see, without reading it,
/// that it has not changed since.</summary>
/// <param name="Content">The first half of the content's SHA-256. The list can have a hundred thousand
/// entries, and this only has to tell one version of a file from another.</param>
public readonly record struct StoredCopy(long Size, DateTime WrittenUtc, Guid Content)
{
    public static Guid ContentOf(string sha256) => Guid.ParseExact(sha256[..32], "N");
}

/// <summary>
/// The agent's own list of what is in the vault, which it cannot ask: it may only write there. One
/// line per stored file, added at the end, so that saving one costs the same however long the list is,
/// and a power cut can at most cost the last line. A file that is missing from the list is simply
/// copied again.
///
/// The list is true for one endpoint id and one set of backups (a database and a vault). When the
/// server names another one, what the list says is stored is not there any more, and it starts empty.
/// </summary>
public sealed class BackupRecord
{
    private readonly object _gate = new();
    private readonly string _path;
    private readonly ILogger _logger;
    private readonly Dictionary<string, StoredCopy> _copies = new(StringComparer.OrdinalIgnoreCase);
    private int _endpointId;
    private string _set = "";

    public BackupRecord(string path, ILogger logger)
    {
        _path = path;
        _logger = logger;
        Load();
    }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _copies.Count;
            }
        }
    }

    /// <summary>Whether it is known which endpoint and backups this list is about.</summary>
    public bool HasOwner
    {
        get
        {
            lock (_gate)
            {
                return _endpointId > 0;
            }
        }
    }

    /// <summary>
    /// Say who this list is about. Returns true when it was about somebody else, or about backups that
    /// are gone, and has been emptied. A server that does not name its set yet changes nothing.
    /// </summary>
    public bool BelongTo(int endpointId, string? set)
    {
        lock (_gate)
        {
            var otherSet = set is not null && _set.Length > 0 && _set != set;
            if (_endpointId == endpointId && !otherSet)
            {
                if (set is not null && _set.Length == 0)
                {
                    _set = set;
                    Append([Owner()]);
                }

                return false;
            }

            var hadEntries = _copies.Count > 0;
            _copies.Clear();
            _endpointId = endpointId;
            _set = set ?? "";
            Rewrite();
            return hadEntries;
        }
    }

    public bool TryGet(string path, out StoredCopy copy)
    {
        lock (_gate)
        {
            return _copies.TryGetValue(path, out copy);
        }
    }

    /// <summary>Whether this file, as the folder lists it, is the one that was stored.</summary>
    public bool Has(FoundFile file) =>
        TryGet(file.Path, out var copy) && copy.Size == file.Size && copy.WrittenUtc == file.WrittenUtc;

    /// <summary>The vault has it. Not saved yet: the server has not been told, and if this PC stops
    /// before it is, the file has to be reported again.</summary>
    public void Remember(string path, StoredCopy copy)
    {
        lock (_gate)
        {
            _copies[path] = copy;
        }
    }

    public void Save(IReadOnlyCollection<(string Path, StoredCopy Copy)> copies)
    {
        if (copies.Count == 0)
        {
            return;
        }

        lock (_gate)
        {
            foreach (var (path, copy) in copies)
            {
                _copies.TryAdd(path, copy); // a newer one may have been remembered since
            }

            Append(copies.Select(c => Entry(c.Path, c.Copy)));
        }
    }

    /// <summary>Drop the entries for which <paramref name="keep"/> is false: files deleted long ago.</summary>
    public void Tidy(Func<string, bool> keep)
    {
        List<string> paths;
        lock (_gate)
        {
            paths = [.. _copies.Keys];
        }

        var gone = paths.Where(p => !keep(p)).ToList(); // asks the disk, so not while holding the lock
        lock (_gate)
        {
            gone.ForEach(p => _copies.Remove(p));
            Rewrite();
        }
    }

    // ------------------------------------------------------------------ the file
    private sealed class Line
    {
        [JsonPropertyName("endpoint")] public int? Endpoint { get; set; }
        [JsonPropertyName("set")] public string? Set { get; set; }
        [JsonPropertyName("path")] public string? Path { get; set; }
        [JsonPropertyName("size")] public long? Size { get; set; }
        [JsonPropertyName("written")] public long? Written { get; set; }
        [JsonPropertyName("content")] public Guid? Content { get; set; }
    }

    private static readonly JsonSerializerOptions Compact = new() { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    private Line Owner() => new() { Endpoint = _endpointId, Set = _set };

    private static Line Entry(string path, StoredCopy copy) =>
        new() { Path = path, Size = copy.Size, Written = copy.WrittenUtc.Ticks, Content = copy.Content };

    private void Load()
    {
        if (!File.Exists(_path))
        {
            return;
        }

        int lines = 0, broken = 0;
        try
        {
            foreach (var text in File.ReadLines(_path))
            {
                lines++;
                Line? line = null;
                try
                {
                    line = JsonSerializer.Deserialize<Line>(text);
                }
                catch (JsonException)
                {
                    // the last line of a run that ended in a power cut
                }

                if (line is { Path: { } path, Size: { } size, Written: { } written, Content: { } content })
                {
                    _copies[path] = new StoredCopy(size, new DateTime(written, DateTimeKind.Utc), content);
                }
                else if (line is { Endpoint: { } endpoint })
                {
                    _endpointId = endpoint;
                    _set = line.Set ?? "";
                }
                else
                {
                    broken++;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning("could not read the list of stored files, so they are all checked again: {Reason}", ex.Message);
            _copies.Clear();
            return;
        }

        // A broken line has no line end, so the next one would be added to it and lost as well.
        if (broken > 0 || lines > (2 * _copies.Count) + 1000)
        {
            Rewrite();
        }
    }

    private void Append(IEnumerable<Line> lines)
    {
        try
        {
            File.AppendAllLines(_path, lines.Select(l => JsonSerializer.Serialize(l, Compact)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning("could not add to the list of stored files: {Reason}", ex.Message);
        }
    }

    private void Rewrite()
    {
        try
        {
            var temp = _path + ".tmp";
            File.WriteAllLines(temp, _copies.Select(c => Entry(c.Key, c.Value)).Prepend(Owner())
                .Select(l => JsonSerializer.Serialize(l, Compact)));
            File.Move(temp, _path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning("could not write the list of stored files: {Reason}", ex.Message);
        }
    }
}
