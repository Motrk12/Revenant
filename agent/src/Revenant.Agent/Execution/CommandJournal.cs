using System.Text.Json;
using Revenant.Agent.Security;

namespace Revenant.Agent.Execution;

/// <summary>
/// What came of the orders carried out in the last day. The server repeats an order whose answer it did
/// not get, newly signed; then it is told what happened the first time instead of the order being
/// carried out twice. Kept on disk, because the answer may have been lost in a restart.
/// </summary>
public sealed class CommandJournal
{
    private const int Most = 5000;
    private static readonly TimeSpan Keep = TimeSpan.FromHours(24);

    public sealed record Entry(bool Success, string Detail, DateTimeOffset At);

    private readonly object _gate = new();
    private readonly string? _path;
    private readonly Dictionary<string, Entry> _done = new(StringComparer.Ordinal);

    /// <param name="path">Where to keep it; null keeps it in memory only.</param>
    public CommandJournal(string? path = null)
    {
        _path = path;
        try
        {
            if (path is not null && File.Exists(path))
            {
                _done = JsonSerializer.Deserialize<Dictionary<string, Entry>>(File.ReadAllText(path)) ?? _done;
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            // Without it, a repeated order is carried out again: each of them can stand that.
        }
    }

    /// <summary>The number alone is not enough: a server that was set up again counts from one.</summary>
    private static string Key(int id, VerifiedCommand command) => $"{id}|{command.EndpointId}|{command.Kind}|{command.Target}";

    public ExecutionResult? ResultOf(int id, VerifiedCommand command)
    {
        lock (_gate)
        {
            return _done.TryGetValue(Key(id, command), out var entry) && DateTimeOffset.UtcNow - entry.At < Keep
                ? new ExecutionResult(entry.Success, entry.Detail)
                : null;
        }
    }

    public void Note(int id, VerifiedCommand command, ExecutionResult result)
    {
        lock (_gate)
        {
            var now = DateTimeOffset.UtcNow;
            _done[Key(id, command)] = new Entry(result.Success, result.Detail, now);
            if (_done.Count > Most || _done.Values.Any(e => now - e.At > Keep))
            {
                foreach (var old in _done.OrderByDescending(e => e.Value.At).Skip(Most)
                             .Concat(_done.Where(e => now - e.Value.At > Keep)).Select(e => e.Key).ToList())
                {
                    _done.Remove(old);
                }
            }

            Save();
        }
    }

    private void Save()
    {
        if (_path is null)
        {
            return;
        }

        try
        {
            File.WriteAllText(_path + ".tmp", JsonSerializer.Serialize(_done));
            File.Move(_path + ".tmp", _path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // still known until the agent restarts
        }
    }
}
