using Microsoft.Extensions.Logging;
using Revenant.Agent.Monitoring;

namespace Revenant.Agent.Backup;

/// <summary>
/// Copies files to the vault as they change. A file stays in here until its content is stored: one
/// that another program has open is read again later, and while the vault does not answer or has no
/// room, everything waits for it. Saving a file twice before it was its turn copies it once, with what
/// it holds then.
///
/// What is still waiting when the agent stops is found again by the first backup, because it is not in
/// the list of stored files.
/// </summary>
public sealed class ChangedFiles(
    ProtectedFolders folders, IBackupStore store, BackupRecord record, BackupReports reports, Func<int> endpointId,
    ILogger<ChangedFiles> logger, BackupTiming? timing = null)
{
    private const int Workers = 4;
    private const int MostTries = 60; // some hours; the regular look through the folders takes over

    // A disk with no room for a file larger than this may still have some for the others.
    private const long Large = 1L << 20;

    private sealed class Item(string path)
    {
        public string Path { get; } = path;
        public string? PreviousPath { get; set; }
        public (FileMeasurement Content, DateTime WrittenUtc)? Measured { get; set; }
        public int Tries { get; set; }
        public int Broken { get; set; }
        public bool Busy { get; set; }
        public bool ChangedAgain { get; set; }
    }

    private readonly BackupTiming _timing = timing ?? new BackupTiming();
    private readonly BackOff _vault = new(timing ?? new BackupTiming());
    private readonly object _gate = new();
    private readonly Dictionary<string, Item> _items = new(StringComparer.OrdinalIgnoreCase);
    private readonly PriorityQueue<Item, (DateTimeOffset At, long Order)> _due = new();
    private readonly HashSet<string> _held = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _news = new(0);
    private long _order;

    /// <summary>What the uploads are waiting for, in words; null when nothing is wrong.</summary>
    public string? Problem => _vault.Problem;

    public int Waiting
    {
        get
        {
            lock (_gate)
            {
                return _items.Count;
            }
        }
    }

    /// <summary>Whether there is a file that could be copied right now: the first backup waits for it.</summary>
    public bool HasWork
    {
        get
        {
            var now = DateTimeOffset.UtcNow;
            lock (_gate)
            {
                return _items.Values.Any(i => i.Busy)
                    || (_vault.Left(now) == TimeSpan.Zero && _due.TryPeek(out _, out var next) && next.At <= now);
            }
        }
    }

    /// <summary>A file changed.</summary>
    /// <param name="measured">What it holds, or null when it could not be read yet.</param>
    public void Add(string path, (FileMeasurement Content, DateTime WrittenUtc)? measured, string? previousPath = null)
    {
        lock (_gate)
        {
            if (_items.TryGetValue(path, out var item))
            {
                item.Measured = measured;
                item.PreviousPath ??= previousPath;
                item.Tries = 0;
                if (item.Busy)
                {
                    item.ChangedAgain = true;
                    return;
                }

                if (measured is null)
                {
                    return; // its next try is planned
                }
            }
            else
            {
                item = new Item(path) { Measured = measured, PreviousPath = previousPath };
                _items[path] = item;
            }

            Plan(item, measured is null ? _timing.ReadAgain[0] : TimeSpan.Zero);
        }

        _news.Release();
    }

    /// <summary>
    /// The first backup asks for a file. False when it is waiting here already; otherwise a change to it
    /// is not copied until <see cref="Release"/>, so its versions reach the vault in the right order.
    /// </summary>
    public bool TryHold(string path)
    {
        lock (_gate)
        {
            return !_items.ContainsKey(path) && _held.Add(path);
        }
    }

    public void Release(string path)
    {
        lock (_gate)
        {
            _held.Remove(path);
        }
    }

    public Task RunAsync(CancellationToken ct) =>
        Task.WhenAll(Enumerable.Range(0, Workers).Select(_ => Task.Run(() => WorkAsync(ct), CancellationToken.None)));

    private async Task WorkAsync(CancellationToken ct)
    {
        try
        {
            while (true)
            {
                var item = await NextAsync(ct);
                TimeSpan? again;
                try
                {
                    again = await CopyAsync(item, ct);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "could not back up {Path}", item.Path);
                    again = ReadAgain(item);
                }

                Finish(item, again);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // stopping
        }
    }

    private async Task<Item> NextAsync(CancellationToken ct)
    {
        while (true)
        {
            var now = DateTimeOffset.UtcNow;
            var wait = TimeSpan.FromSeconds(30);
            if (endpointId() <= 0)
            {
                wait = _timing.Tick; // versions filed under the wrong id would never be found again
            }
            else if (_vault.Left(now) is var left && left > TimeSpan.Zero)
            {
                wait = left;
            }
            else
            {
                lock (_gate)
                {
                    // An entry that is not the item's latest plan any more, or whose item is gone, is old.
                    while (_due.TryPeek(out var next, out var planned) && planned.At <= now)
                    {
                        _due.Dequeue();
                        if (next.Busy || !_items.TryGetValue(next.Path, out var current) || current != next)
                        {
                            continue;
                        }

                        if (_held.Contains(next.Path))
                        {
                            Plan(next, _timing.Tick);
                            continue;
                        }

                        next.Busy = true;
                        return next;
                    }

                    if (_due.TryPeek(out _, out var later))
                    {
                        wait = later.At - now;
                    }
                }
            }

            await _news.WaitAsync(wait < TimeSpan.FromSeconds(30) ? wait : TimeSpan.FromSeconds(30), ct);
        }
    }

    /// <summary>Copy one file. Returns when to try it again, or null when it is done with.</summary>
    private async Task<TimeSpan?> CopyAsync(Item item, CancellationToken ct)
    {
        if (folders.IsOurOwn(item.Path))
        {
            return null; // the server has said so since this was queued
        }

        string? previous;
        (FileMeasurement Content, DateTime WrittenUtc)? known;
        lock (_gate)
        {
            (known, previous) = (item.Measured, item.PreviousPath);
            item.Measured = null; // a retry reads the file again
        }

        if (known is null)
        {
            try
            {
                var content = FileMeasure.Measure(item.Path, BehaviourSequence.HighEntropyThreshold, out var writtenUtc);
                known = (content, writtenUtc);
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                return null;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return ReadAgain(item);
            }
        }

        var (measured, written) = known.Value;
        var result = await store.PushAsync(endpointId(), item.Path, measured.Sha256, canWait: false, ct);
        if (result.Outcome == PushOutcome.NoRoom && measured.Size > Large)
        {
            logger.LogWarning("no room on the server for {Path}: {Reason}", item.Path, result.Detail);
            return _timing.ReadAgain[^1];
        }

        if (BackOff.ProblemOf(result) is { } problem)
        {
            if (_vault.Failed(problem))
            {
                logger.LogWarning("backups wait: {Problem} ({Detail})", problem, result.Detail);
            }

            lock (_gate)
            {
                item.Measured ??= known; // unless it changed again, it needs no second reading
            }

            if (result.Outcome == PushOutcome.Unreachable && ++item.Broken >= BackOff.MostBroken
                && await store.AnswersAsync(ct))
            {
                logger.LogWarning("uploading {Path} keeps breaking off: {Reason}", item.Path, result.Detail);
                _vault.Worked();
                return _timing.ReadAgain[^1];
            }

            return TimeSpan.Zero;
        }

        if (_vault.Problem is not null)
        {
            logger.LogInformation("backups go on");
        }

        _vault.Worked();
        switch (result.Outcome)
        {
            case PushOutcome.Stored:
                var copy = new StoredCopy(measured.Size, written, StoredCopy.ContentOf(measured.Sha256));
                record.Remember(item.Path, copy);
                reports.Add(new BackupReport(item.Path, measured, copy, previous, Found: false));
                return null;
            case PushOutcome.Gone:
                return null;
            case PushOutcome.Rejected:
                logger.LogWarning("the vault did not take {Path}: {Reason}", item.Path, result.Detail);
                return ReadAgain(item);
            default: // it changed while it was sent, or somebody is writing to it
                return ReadAgain(item);
        }
    }

    private TimeSpan? ReadAgain(Item item)
    {
        if (item.Tries >= MostTries)
        {
            logger.LogWarning("gave up on backing up {Path} for now", item.Path);
            return null;
        }

        return _timing.ReadAgain[Math.Min(item.Tries++, _timing.ReadAgain.Length - 1)];
    }

    private void Finish(Item item, TimeSpan? again)
    {
        lock (_gate)
        {
            item.Busy = false;
            if (item.ChangedAgain)
            {
                item.ChangedAgain = false;
                Plan(item, item.Measured is null ? _timing.ReadAgain[0] : TimeSpan.Zero);
            }
            else if (again is { } delay)
            {
                Plan(item, delay);
            }
            else
            {
                _items.Remove(item.Path);
                return;
            }
        }

        _news.Release();
    }

    private void Plan(Item item, TimeSpan delay) => _due.Enqueue(item, (DateTimeOffset.UtcNow + delay, _order++));
}
