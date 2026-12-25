using Microsoft.Extensions.Logging;
using Revenant.Agent.Configuration;
using Revenant.Agent.Monitoring;

namespace Revenant.Agent.Backup;

/// <summary>
/// Copies the files that were there before protection began, and those that changed while the agent was
/// not running. It goes through the protected folders when the agent starts and every few hours after
/// that, compares each file with the list of what is stored (without reading it) and copies what is
/// missing: one file at a time, and only while no changed file is waiting to be copied.
/// </summary>
public sealed class FirstBackup(
    ProtectedFolders folders, IBackupStore store, BackupRecord record, ChangedFiles changed,
    BackupReports reports, Func<int> endpointId, ILogger<FirstBackup> logger, BackupTiming? timing = null)
{
    // Up to this size the most recently used files go first; larger ones follow at the end.
    private const long Large = 50L << 20;

    // The vault refuses a large file when a smaller one would still fit. After this many in a row
    // there is no room for anything.
    private const int NoRoomInARow = 5;

    // A file that is still being written after so many rounds is written all the time, like a log.
    // The watcher copies it whenever it can.
    private const int MostUnfinishedRounds = 3;

    private readonly BackupTiming _timing = timing ?? new BackupTiming();
    private readonly BackOff _vault = new(timing ?? new BackupTiming());
    private readonly SemaphoreSlim _wakeUp = new(0);
    private volatile bool _startOver;
    private volatile bool _lookSoon;
    private volatile BackupStatus _status = new();
    private int _unfinishedInARow;
    private bool _refused;

    public BackupStatus Status => _status;

    /// <summary>What was stored is gone, or a folder has appeared: begin again now.</summary>
    public void StartOver()
    {
        _startOver = true;
        _wakeUp.Release();
    }

    /// <summary>Something happened that the watcher does not report file by file, such as a folder being
    /// moved in. Look through everything once more in a while.</summary>
    public void LookSoon()
    {
        if (!_lookSoon)
        {
            _lookSoon = true;
            _wakeUp.Release();
        }
    }

    public async Task RunAsync(CancellationToken ct)
    {
        try
        {
            while (true)
            {
                while (endpointId() <= 0 || !record.HasOwner)
                {
                    Say(s => s with { State = BackupStatus.Waiting, Problem = "the server has not answered yet" });
                    await Task.Delay(_timing.Tick, ct);
                }

                TimeSpan next;
                try
                {
                    next = await RoundAsync(ct);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "going through the protected folders failed");
                    next = _timing.Later;
                }

                await RestAsync(next, ct);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // stopping
        }
    }

    private async Task RestAsync(TimeSpan time, CancellationToken ct)
    {
        var until = DateTimeOffset.UtcNow + time;
        while (!_startOver && DateTimeOffset.UtcNow is var now && now < until)
        {
            if (_lookSoon)
            {
                var soon = now + _timing.Soon;
                until = soon < until ? soon : until;
                _lookSoon = false;
            }

            await _wakeUp.WaitAsync(until - now, ct);
        }
    }

    private enum Copy
    {
        Stored,
        Gone,
        StillChanging,
        Unreadable,
        NoRoom,
        VaultInTrouble,
    }

    /// <summary>Go through the folders once and copy what is missing. Returns when to do it next.</summary>
    private async Task<TimeSpan> RoundAsync(CancellationToken ct)
    {
        _startOver = _lookSoon = false;
        var todo = Compare(ct);
        if (todo.Count > 0)
        {
            logger.LogInformation("first backup: {Count} of {Total} files to copy", todo.Count, _status.FilesTotal);
        }

        if (todo.Count > 0)
        {
            Say(s => s with { State = BackupStatus.Copying });
        }

        int stillChanging = 0, noRoom = 0, noRoomInARow = 0, broken = 0;
        for (var i = 0; i < todo.Count && noRoomInARow < NoRoomInARow; i++)
        {
            await GiveWayAsync(ct);
            if (_startOver)
            {
                return TimeSpan.Zero;
            }

            var file = todo[i];
            var copy = await CopyAsync(file, ct);
            broken = copy is Copy.VaultInTrouble ? broken + 1 : 0;
            if (broken >= BackOff.MostBroken && !_refused && await store.AnswersAsync(ct))
            {
                logger.LogWarning("the first backup passed over {Path}: its upload keeps breaking off", file.Path);
                (broken, copy) = (0, Copy.Unreadable);
                _vault.Worked();
            }

            switch (copy)
            {
                case Copy.Stored:
                    noRoomInARow = 0;
                    Say(s => s with { FilesStored = s.FilesStored + 1, BytesStored = s.BytesStored + file.Size, Problem = null });
                    break;
                case Copy.Gone:
                    Say(s => s with { FilesTotal = s.FilesTotal - 1, BytesTotal = s.BytesTotal - file.Size });
                    break;
                case Copy.StillChanging:
                    stillChanging++;
                    break;
                case Copy.Unreadable:
                    Say(s => s with { Unreadable = s.Unreadable + 1 });
                    break;
                case Copy.NoRoom:
                    noRoom++;
                    noRoomInARow++;
                    break;
                case Copy.VaultInTrouble:
                    Say(s => s with { State = BackupStatus.Waiting, Problem = _vault.Problem });
                    await Task.Delay(_vault.Left(DateTimeOffset.UtcNow), ct);
                    Say(s => s with { State = BackupStatus.Copying });
                    i--; // the same file again
                    break;
            }
        }

        if (noRoom > 0)
        {
            Say(s => s with { State = BackupStatus.Waiting, Problem = "the server's backup disk is full" });
            logger.LogWarning("first backup: the server's backup disk is full; {Count} files are not copied yet",
                _status.FilesTotal - _status.FilesStored);
            return _timing.Later;
        }

        if (stillChanging > 0 && ++_unfinishedInARow < MostUnfinishedRounds)
        {
            return _timing.Soon; // done in a moment, and it stays "copying" until then
        }

        _unfinishedInARow = 0;

        Say(s => s with { State = BackupStatus.Done });
        if (todo.Count > 0)
        {
            logger.LogInformation("first backup: {Status}", _status.Describe());
        }

        return _status.Unreadable > 0 || stillChanging > 0 ? _timing.Later : _timing.Regularly;
    }

    /// <summary>What is in the folders and not in the list of stored files.</summary>
    private List<FoundFile> Compare(CancellationToken ct)
    {
        // The regular look through the folders does not take back that everything is done.
        if (_status.State != BackupStatus.Done)
        {
            Say(s => s with { State = BackupStatus.Checking, Problem = null });
        }

        var todo = new List<FoundFile>();
        long total = 0, stored = 0, bytesTotal = 0, bytesStored = 0, cloudOnly = 0;
        var looked = new List<string>();
        foreach (var root in folders.Roots.Where(Directory.Exists))
        {
            looked.Add(root);
            foreach (var file in folders.Files(root))
            {
                ct.ThrowIfCancellationRequested();
                if (file.CloudOnly)
                {
                    cloudOnly++;
                    continue;
                }

                total++;
                bytesTotal += file.Size;
                if (record.Has(file))
                {
                    stored++;
                    bytesStored += file.Size;
                }
                else
                {
                    todo.Add(file);
                }
            }
        }

        _status = new BackupStatus
        {
            State = _status.State,
            FilesTotal = total, FilesStored = stored,
            BytesTotal = bytesTotal, BytesStored = bytesStored,
            CloudOnly = cloudOnly,
        };

        // Files that were deleted long ago stay in the list; clear them out when there are many.
        if (record.Count > total + 1000 + (total / 4))
        {
            record.Tidy(path => !looked.Any(root => ProtectedFolders.IsUnder(path, root)) || File.Exists(path));
        }

        return [.. todo.OrderBy(f => f.Size > Large).ThenByDescending(f => f.WrittenUtc)];
    }

    /// <summary>Files that change now are copied first.</summary>
    private async Task GiveWayAsync(CancellationToken ct)
    {
        while (changed.HasWork && !_startOver)
        {
            await Task.Delay(_timing.Tick, ct);
        }
    }

    private async Task<Copy> CopyAsync(FoundFile file, CancellationToken ct)
    {
        // The watcher sees a file being written; copying it from here as well would only race with that.
        var lastTouched = file.WrittenUtc > file.CreatedUtc ? file.WrittenUtc : file.CreatedUtc;
        var age = DateTime.UtcNow - lastTouched;
        if ((age >= TimeSpan.Zero && age < _timing.Settle) || !changed.TryHold(file.Path))
        {
            return record.Has(file) ? Copy.Stored : Copy.StillChanging;
        }

        try
        {
            return await HeldCopyAsync(file, ct);
        }
        finally
        {
            changed.Release(file.Path);
        }
    }

    private async Task<Copy> HeldCopyAsync(FoundFile file, CancellationToken ct)
    {
        FileMeasurement content;
        DateTime written;
        try
        {
            content = FileMeasure.Measure(file.Path, BehaviourSequence.HighEntropyThreshold, out written);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return Copy.Gone;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Copy.Unreadable;
        }

        var copy = new StoredCopy(content.Size, written, StoredCopy.ContentOf(content.Sha256));
        if (record.TryGet(file.Path, out var known) && known.Content == copy.Content)
        {
            record.Remember(file.Path, copy); // only its date changed
            record.Save([(file.Path, copy)]);
            return Copy.Stored;
        }

        var result = await store.PushAsync(endpointId(), file.Path, content.Sha256, canWait: true, ct);
        switch (result.Outcome)
        {
            case PushOutcome.Stored:
                _vault.Worked();
                record.Remember(file.Path, copy);
                reports.Add(new BackupReport(file.Path, content, copy, null, Found: true));
                return Copy.Stored;
            case PushOutcome.Gone:
                return Copy.Gone;
            case PushOutcome.Changed:
                return Copy.StillChanging;
            case PushOutcome.NoRoom:
                return Copy.NoRoom;
            case PushOutcome.Refused or PushOutcome.Unreachable:
                _refused = result.Outcome == PushOutcome.Refused;
                if (_vault.Failed(BackOff.ProblemOf(result)!))
                {
                    logger.LogWarning("the first backup waits: {Problem} ({Detail})", _vault.Problem, result.Detail);
                }

                return Copy.VaultInTrouble;
            default:
                logger.LogWarning("the first backup passed over {Path}: {Reason}", file.Path, result.Detail);
                return Copy.Unreadable;
        }
    }

    private void Say(Func<BackupStatus, BackupStatus> change) => _status = change(_status);
}
