using System.Collections.Concurrent;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Revenant.Agent.Backup;
using Revenant.Agent.Communication;
using Revenant.Agent.Configuration;
using Revenant.Agent.Execution;
using Revenant.Agent.Monitoring;
using Revenant.Agent.Security;

namespace Revenant.Agent;

/// <summary>
/// The endpoint agent. Watches protected folders, has every file in them copied to the vault (those
/// that change first, the others one by one), streams events + the behaviour model's write sequence
/// to the backend over mutual TLS, and executes signed backend commands.
/// It observes and obeys; it never decides.
/// </summary>
public sealed class Worker(
    IOptions<AgentOptions> options,
    BackendClient backend,
    VaultClient vault,
    VaultKey vaultKey,
    ProtectedFolders folders,
    BackupRecord record,
    BackupReports reports,
    ChangedFiles changed,
    FirstBackup firstBackup,
    CommandExecutor executor,
    FileRestore restore,
    OwnWrites own,
    CommandJournal journal,
    CommandVerification verification,
    CommandGuard guard,
    ProcessMonitor processMonitor,
    NetworkMonitor networkMonitor,
    FolderHistory folderHistory,
    Firewall firewall,
    ILogger<Worker> logger) : BackgroundService
{
    private readonly AgentOptions _options = options.Value;
    private readonly string _settingsPath = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
    private readonly string _statusPath = Path.Combine(AppContext.BaseDirectory, AgentStatus.FileName);

    private const int ResendPerCycle = 25;
    private const int StoredFilesPerBatch = 2000;
    private const int RestoresAtOnce = 3;

    // A PC on which nothing happens still reports now and then: the answer says whether its backups
    // are still there.
    private static readonly TimeSpan LongestQuiet = TimeSpan.FromMinutes(1);
    private string _savedVaultKey = vaultKey.Current;
    private DateTimeOffset _lastBatch = DateTimeOffset.MinValue;
    private BackupStatus? _reportedBackup;

    // Re-finding the server after its address changes: only servers carrying this agent's own CA.
    private static readonly TimeSpan SearchInterval = TimeSpan.FromSeconds(30);
    private string? _caFingerprint;
    private DateTimeOffset _lastSearch = DateTimeOffset.MinValue;
    private int _consolePort = 8000;
    private string? _note;

    private readonly ConcurrentQueue<FileChange> _changes = new();
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _missing = new(StringComparer.OrdinalIgnoreCase);

    // Restores, which download, have their own lane: a stop order must not wait behind one.
    private readonly Channel<(int Id, VerifiedCommand Command)> _restores =
        Channel.CreateUnbounded<(int, VerifiedCommand)>();
    private readonly ConcurrentDictionary<int, byte> _working = new();

    private readonly BehaviourSequence _behaviour = new();

    // Who did the writing: every process's write counter over the behaviour model's window.
    private readonly WriteAttribution _writes = new(TimeSpan.FromSeconds(BehaviourSequence.Length), Environment.ProcessId);

    // Windows often raises two Changed events for one save. Counting both would double the blocks
    // the behaviour model sees and push a duplicate vault version, so identical content seen again
    // for the same path within this interval is ignored.
    private static readonly TimeSpan DuplicateWindow = TimeSpan.FromSeconds(2);
    private readonly Dictionary<string, (string Sha256, DateTimeOffset At)> _lastContent =
        new(StringComparer.OrdinalIgnoreCase);

    // Folders being rescanned after their watcher lost events; one rescan per folder at a time.
    private readonly HashSet<string> _rescanning = new(StringComparer.OrdinalIgnoreCase);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation(
            "Revenant agent starting (sandbox={Sandbox}); watching {Count} folder(s)",
            _options.SandboxMode, _options.ProtectedFolders.Length);

        _caFingerprint = ServerDiscovery.CaFingerprint(_options.CaCertPath);

        // Learn the endpoint id before anything is backed up: versions filed under the wrong id are
        // invisible to recovery. If the backend is unreachable, the first batch that lands teaches it.
        if (await backend.SendBatchAsync(NewBatch(), stoppingToken))
        {
            LeaveOutTheServersFolder();
        }

        CheckBackupsAreStillThere();
        KeepNewVaultKey();
        WriteStatus();

        WatchFolders();
        restore.CleanUp();
        processMonitor.Start();
        networkMonitor.Start();

        var interval = TimeSpan.FromSeconds(Math.Max(1, _options.BatchIntervalSeconds));

        // Commands have their own loop, long-polling the server, so a command is collected the moment
        // it is issued instead of waiting for the next batch cycle.
        var commandLoop = RunCommandLoopAsync(interval, stoppingToken);
        var copying = Task.WhenAll(changed.RunAsync(stoppingToken), firstBackup.RunAsync(stoppingToken));
        var restoring = Task.WhenAll(Enumerable.Range(0, RestoresAtOnce).Select(_ => RunRestoresAsync(stoppingToken)));

        using var timer = new PeriodicTimer(interval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    WatchFolders();
                    await FlushAsync(processMonitor, stoppingToken);
                    KeepNewVaultKey();
                    await FindServerIfLostAsync(stoppingToken);
                    if (!_options.SandboxMode)
                    {
                        firewall.KeepIsolationCurrent(ServerUrls());
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "agent cycle failed");
                }

                WriteStatus();
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // stopping
        }

        await Task.WhenAll(commandLoop, copying, restoring);

        foreach (var watcher in _watchers.Values)
        {
            watcher.Dispose();
        }

        networkMonitor.Dispose();
    }

    /// <summary>
    /// Watch every protected folder that is there. Called every cycle: a folder on a drive that is
    /// plugged in later, or one that was removed and made again, is picked up then.
    /// </summary>
    private void WatchFolders()
    {
        foreach (var folder in folders.Roots)
        {
            try
            {
                WatchFolder(folder);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                if (_missing.Add(folder)) // tried again every cycle, said once
                {
                    logger.LogWarning("cannot watch {Folder}: {Reason}", folder, ex.Message);
                }
            }
        }
    }

    private void WatchFolder(string folder)
    {
        if (!Directory.Exists(folder))
        {
            if (_missing.Add(folder))
            {
                logger.LogWarning("protected folder does not exist: {Folder}", folder);
            }

            return;
        }

        if (_watchers.Remove(folder, out var known))
        {
            if (known.EnableRaisingEvents)
            {
                _watchers[folder] = known;
                return;
            }

            known.Dispose(); // what it was watching is gone
            _missing.Add(folder);
        }

        var watcher = new FileSystemWatcher(folder)
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName
                | NotifyFilters.LastWrite | NotifyFilters.Size,
            // The largest buffer Windows allows (64 KB, the default is 8 KB): a burst of changes
            // that outruns it makes Windows drop notifications.
            InternalBufferSize = 64 * 1024,
        };
        watcher.Created += (_, e) => OnChanged(FileChangeKind.Created, e.FullPath);
        watcher.Changed += (_, e) => OnChanged(FileChangeKind.Modified, e.FullPath);
        watcher.Deleted += (_, e) => OnChanged(FileChangeKind.Deleted, e.FullPath);
        watcher.Renamed += (_, e) => OnRenamed(e.OldFullPath, e.FullPath);
        watcher.Error += (_, e) => OnWatcherError(watcher, folder, e.GetException());
        watcher.EnableRaisingEvents = true;
        _watchers[folder] = watcher;
        folderHistory.Seen(folder);
        if (_missing.Remove(folder))
        {
            logger.LogInformation("protected folder is there now: {Folder}", folder);
            firstBackup.StartOver();
        }

        FindChangesFromJustBefore(folder);
    }

    /// <summary>
    /// Files written in the last half minute, before the agent was watching, are treated as changes it
    /// saw: when somebody stops the agent in the middle of an attack, the files encrypted until
    /// Windows has started it again are part of that attack.
    /// </summary>
    private void FindChangesFromJustBefore(string folder) => _ = Task.Run(() =>
    {
        try
        {
            var since = DateTimeOffset.UtcNow - TimeSpan.FromSeconds(BehaviourSequence.Length);
            foreach (var (path, writtenAt) in MissedChanges.Find(folder, since))
            {
                // One the agent stored and reported before it was restarted is no news.
                if (!record.TryGet(path, out var stored) || stored.WrittenUtc != writtenAt.UtcDateTime)
                {
                    OnChanged(FileChangeKind.Modified, path, writtenAt, rescan: true);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            logger.LogWarning(ex, "looking for recent changes in {Folder} failed", folder);
        }
    });

    /// <summary>
    /// The watcher lost events: its buffer overflowed in a burst, or the folder became unreachable.
    /// Find the files written in the behaviour window by their last-write time and process them as
    /// if their events had arrived, so neither the backup nor the behaviour model misses them.
    /// </summary>
    private void OnWatcherError(FileSystemWatcher watcher, string folder, Exception error)
    {
        logger.LogWarning("file watcher on {Folder} lost events ({Reason}); rescanning recent changes",
            folder, error.Message);
        lock (_rescanning)
        {
            if (!_rescanning.Add(folder))
            {
                return; // a rescan of this folder is already running; it will see these changes too
            }
        }

        _ = Task.Run(() =>
        {
            try
            {
                if (!watcher.EnableRaisingEvents && Directory.Exists(folder))
                {
                    watcher.EnableRaisingEvents = true;
                }

                var since = DateTimeOffset.UtcNow - TimeSpan.FromSeconds(BehaviourSequence.Length);
                foreach (var (path, writtenAt) in MissedChanges.Find(folder, since))
                {
                    OnChanged(FileChangeKind.Modified, path, writtenAt, rescan: true);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                logger.LogWarning(ex, "rescan of {Folder} failed", folder);
            }
            finally
            {
                lock (_rescanning)
                {
                    _rescanning.Remove(folder);
                }
            }
        });
    }

    private void OnChanged(FileChangeKind kind, string path) => OnChanged(kind, path, null, rescan: false);

    private void OnChanged(FileChangeKind kind, string path, DateTimeOffset? writtenAt, bool rescan)
    {
        if (folders.IsOurOwn(path))
        {
            return;
        }

        if (kind is not FileChangeKind.Deleted && Directory.Exists(path))
        {
            // A folder that was moved in is reported once, not file by file. A new one is empty.
            if (kind is FileChangeKind.Created && HasFiles(path))
            {
                firstBackup.LookSoon();
            }

            return;
        }

        var now = DateTimeOffset.UtcNow;
        long size = 0;
        WriteProfile write = default;
        if (kind is not FileChangeKind.Deleted)
        {
            try
            {
                if (ProtectedFolders.IsCloudOnly(File.GetAttributes(path)))
                {
                    return; // reading it would download it
                }

                // One streaming pass: hash and per-block entropy, never the whole file in memory.
                var measured = FileMeasure.Measure(path, BehaviourSequence.HighEntropyThreshold, out var writtenUtc);
                if (IsDuplicate(path, measured.Sha256, now, rescan))
                {
                    return;
                }

                // The current content becomes a new vault version (write-once; recovery picks an older
                // clean one). Uploaded elsewhere, so the watcher's thread is not held up.
                changed.Add(path, (measured, writtenUtc));
                if (own.Is(path, measured.Sha256))
                {
                    return; // the agent's own repair, not somebody rewriting files
                }

                size = measured.Size;
                write = measured.Write;
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                // gone again already
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                changed.Add(path, null); // somebody is still writing to it: read once they are done
            }
        }

        // A rescanned write is placed at the second it happened, not the second it was found.
        _changes.Enqueue(new FileChange(kind, path, writtenAt ?? now, size, write));
    }

    /// <summary>
    /// A file got a new name. Its content is backed up under that name too, so a document saved through
    /// a temporary file has a version under its own path. If it was rewritten just before, and the
    /// rename came before the agent could read it, this is also where that write is counted.
    /// </summary>
    private void OnRenamed(string oldPath, string path)
    {
        if (folders.IsOurOwn(path))
        {
            return;
        }

        if (Directory.Exists(path))
        {
            firstBackup.LookSoon(); // every file in it has a new path
            return;
        }

        var now = DateTimeOffset.UtcNow;
        var change = new FileChange(FileChangeKind.Renamed, path, now, PreviousPath: oldPath);
        if (File.Exists(path))
        {
            try
            {
                if (ProtectedFolders.IsCloudOnly(File.GetAttributes(path)))
                {
                    return; // reading it would download it
                }

                var measured = FileMeasure.Measure(path, BehaviourSequence.HighEntropyThreshold, out var writtenUtc);
                var writtenAt = new DateTimeOffset(writtenUtc, TimeSpan.Zero);
                string? lastRead;
                lock (_lastContent)
                {
                    lastRead = _lastContent.Remove(oldPath, out var last) ? last.Sha256 : null;
                    _lastContent[path] = (measured.Sha256, now);
                }

                if (Renames.HidAWrite(measured.Sha256, lastRead, writtenAt, now))
                {
                    change = change with { Timestamp = writtenAt, SizeBytes = measured.Size, Write = measured.Write };
                }

                changed.Add(path, (measured, writtenUtc), oldPath);
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                // gone again already
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                changed.Add(path, null, oldPath); // read once nobody is writing to it
            }
        }

        _changes.Enqueue(change);
    }

    private static bool HasFiles(string folder)
    {
        try
        {
            return Directory.EnumerateFileSystemEntries(folder).Any();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private bool IsDuplicate(string path, string sha256, DateTimeOffset now, bool rescan = false)
    {
        lock (_lastContent)
        {
            // A rescan finds files the watcher may already have reported: unchanged content since the
            // last time this path was seen is not a new write, however long ago that was.
            if (_lastContent.TryGetValue(path, out var last) && last.Sha256 == sha256
                && (rescan || now - last.At < DuplicateWindow))
            {
                return true;
            }

            _lastContent[path] = (sha256, now);
            if (_lastContent.Count > 4096)
            {
                foreach (var stale in _lastContent.Where(e => now - e.Value.At >= DuplicateWindow).Select(e => e.Key).ToList())
                {
                    _lastContent.Remove(stale);
                }
            }

            return false;
        }
    }

    /// <summary>Puts what was stored since the last report into this one, so the server knows which
    /// versions there are and what they look like.</summary>
    private static void Describe(EventBatch batch, List<BackupReport> stored)
    {
        foreach (var file in stored)
        {
            if (file.Found)
            {
                batch.Found.Add(new FoundFileDto
                {
                    Path = file.Path,
                    Sha256 = file.Content.Sha256,
                    SizeBytes = file.Content.Size,
                    HighEntropyRatio = file.Content.HighEntropyRatio,
                    Format = file.Content.Format,
                    ChangedAt = new DateTimeOffset(file.Copy.WrittenUtc, TimeSpan.Zero),
                });
                continue;
            }

            var payload = new Dictionary<string, object?>
            {
                ["path"] = file.Path,
                ["sha256"] = file.Content.Sha256,
                ["size_bytes"] = file.Content.Size,
                ["high_entropy_ratio"] = file.Content.HighEntropyRatio,
                // Photos and Office documents look random too; a lost format gives their encryption away.
                ["format"] = file.Content.Format,
            };
            if (file.PreviousPath is not null)
            {
                payload["previous_path"] = file.PreviousPath;
            }

            batch.Events.Add(new AgentEvent { Type = "file_version", Ts = file.At, Payload = payload });
        }
    }

    /// <summary>
    /// The list of stored files is true for one database and one vault. The server names them with every
    /// answer; if they are others than before, everything has to be copied again.
    /// </summary>
    /// <returns>False when the backups are gone.</returns>
    private bool CheckBackupsAreStillThere()
    {
        if (backend.AssignedEndpointId <= 0 || !record.BelongTo(backend.AssignedEndpointId, backend.BackupSet))
        {
            return true;
        }

        logger.LogWarning("the server does not have this PC's earlier backups any more; copying every file again");
        firstBackup.StartOver();
        return false;
    }

    /// <summary>
    /// A server on this same PC writes a copy of every file into its folder. When a protected folder is
    /// around that one, such as a whole drive, copying from there would never end. Only called when the
    /// server has just answered: while it is away, what it said last still counts.
    /// </summary>
    private void LeaveOutTheServersFolder()
    {
        var folder = backend.ServerData ?? "";
        if (!folders.LeaveOut(folder))
        {
            return;
        }

        logger.LogInformation("the server's own data on this PC, which is not backed up: {Folder}", folder.Length > 0 ? folder : "none");
        firstBackup.StartOver();
        try
        {
            AgentSettingsFile.SetServerDataFolder(_settingsPath, folder);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning("could not save the server's data folder: {Reason}", ex.Message);
        }
    }

    /// <summary>The server gave this PC another key for the vault. It is in use already; this keeps it for
    /// the next start.</summary>
    private void KeepNewVaultKey()
    {
        var key = vaultKey.Current;
        if (key == _savedVaultKey)
        {
            return;
        }

        _savedVaultKey = key;
        logger.LogInformation("the server gave this PC its own key for the backups");
        try
        {
            AgentSettingsFile.SetVaultToken(_settingsPath, key);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Not tried again: after a restart the server sees the old key and sends this one once more.
            logger.LogWarning("could not save the new key for the backups: {Reason}", ex.Message);
        }
    }

    /// <summary>The state of the backups, for the console and the Revenant Agent window.</summary>
    private BackupStatus BackupNow()
    {
        var status = firstBackup.Status;
        return status.Problem is null && changed.Problem is { } problem ? status with { Problem = problem } : status;
    }

    private async Task FlushAsync(ProcessMonitor processMonitor, CancellationToken ct)
    {
        var changes = new List<FileChange>();
        while (_changes.TryDequeue(out var change))
        {
            changes.Add(change);
        }

        var processStarts = processMonitor.Drain();
        var batch = NewBatch();

        var stored = reports.Take(StoredFilesPerBatch);
        Describe(batch, stored);

        foreach (var change in changes)
        {
            var payload = new Dictionary<string, object?> { ["path"] = change.Path, ["kind"] = change.Kind.ToString() };
            if (change.PreviousPath is not null)
            {
                payload["old_path"] = change.PreviousPath;
            }

            batch.Events.Add(new AgentEvent { Type = "file", Ts = change.Timestamp, Payload = payload });
        }

        foreach (var start in processStarts)
        {
            batch.Events.Add(new AgentEvent
            {
                Type = "process",
                Ts = DateTimeOffset.UtcNow,
                Payload = new()
                {
                    ["image"] = start.Image,
                    ["pid"] = start.Pid,
                    ["parent_pid"] = start.ParentPid,
                    ["command_line"] = start.CommandLine,
                },
            });
        }

        // Sampled every cycle, writes or not, so the window always has a baseline to measure from.
        try
        {
            var server = LocalServer.Pids(ServerUrls());
            _writes.Add(DateTimeOffset.UtcNow, ProcessIo.Snapshot().Where(p => !server.Contains(p.Pid)));
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "process write counters unavailable this cycle");
        }

        // Sent every cycle while any of the last 30 seconds saw writes, so an attack is seen at several
        // positions in the window as it slides, not only in the batch where it began.
        _behaviour.Add(changes);
        var now = DateTimeOffset.UtcNow;
        var sequence = _behaviour.Snapshot(now);

        // The process that wrote the most since the files began to change: the one the backend stops
        // if it decides this is an attack. Also sent without a sequence, because a burst that is over
        // in a second is too little for the model but not for the server's encryption rule.
        if (_behaviour.Writes(now) is { } writes && _writes.Suspect(writes.Since, writes.Bytes) is { } suspect)
        {
            batch.Suspect = new SuspectProcessDto
            {
                Pid = suspect.Pid,
                Image = suspect.Image,
                Path = suspect.Path,
                StartedAt = suspect.StartedAt,
                WriteBytes = suspect.WriteBytes,
            };
        }

        if (sequence is not null)
        {
            batch.Features.Add(new FeatureSample { Kind = "behaviour", Values = sequence, Suspect = batch.Suspect });
        }

        // Finished network flows the sensor captured this cycle: one network feature sample each, so
        // the model classifies the PC's real traffic the same way it classifies the replayed fixtures.
        foreach (var flowSample in networkMonitor.DrainCompleted())
        {
            batch.Features.Add(flowSample);
        }

        var backup = BackupNow();
        batch.Backup = backup != _reportedBackup ? backup : null;
        if (batch.Events.Count == 0 && batch.Features.Count == 0 && batch.Found.Count == 0 && batch.Backup is null
            && now - _lastBatch < LongestQuiet)
        {
            return;
        }

        var sent = await backend.SendBatchAsync(batch, ct);
        var known = true;
        if (sent)
        {
            _lastBatch = now;
            _reportedBackup = backup;
            LeaveOutTheServersFolder();
            known = CheckBackupsAreStillThere();
        }
        else if (batch.Events.Count > 0 || batch.Features.Count > 0 || batch.Found.Count > 0)
        {
            batch.Backup = null; // by the time it is sent again, that is old
            if (!Spool(batch))
            {
                stored.ForEach(reports.Add);
                return;
            }
        }

        // Only now: a file the server was never told about has to be reported again after a restart.
        if (known)
        {
            record.Save([.. stored.Select(s => (s.Path, s.Copy))]);
        }

        if (sent)
        {
            await ResendSpooledAsync(ct);
        }
    }

    private EventBatch NewBatch() => new()
    {
        Hostname = Environment.MachineName,
        OsVersion = Environment.OSVersion.VersionString,
        AgentVersion = GetType().Assembly.GetName().Version?.ToString(),
        CapturedAt = DateTimeOffset.UtcNow,
    };

    /// <summary>
    /// Collects and runs commands until the agent stops. Each call long-polls: the server answers as
    /// soon as a command is issued, or empty after its wait limit, and the loop asks again at once.
    /// A failed call (server unreachable or refusing) backs off for one cycle.
    /// </summary>
    private async Task RunCommandLoopAsync(TimeSpan backoff, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (!await ProcessCommandsAsync(ct))
                {
                    await Task.Delay(backoff, ct);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "command loop failed");
                try
                {
                    await Task.Delay(backoff, ct);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }
        }
    }

    /// <summary>One long-poll for commands; false when the server could not be asked.</summary>
    private async Task<bool> ProcessCommandsAsync(CancellationToken ct)
    {
        // Every command is checked against this agent's endpoint id, so learn it first: an agent
        // that started while the server was away has not been told yet.
        if (backend.AssignedEndpointId <= 0)
        {
            await backend.SendBatchAsync(NewBatch(), ct);
            if (backend.AssignedEndpointId <= 0)
            {
                return false;
            }
        }

        var commands = await backend.GetCommandsAsync(wait: true, [.. _working.Keys], ct);
        if (commands is null)
        {
            return false;
        }

        var verifier = verification.Verifier;
        ManagementServer? server = null; // listed once per batch, when the first command is carried out
        foreach (var command in commands)
        {
            if (_working.ContainsKey(command.Id))
            {
                continue; // answered once it is done
            }

            if (verifier is null)
            {
                logger.LogWarning("no command public key installed; rejecting command {Id}", command.Id);
                await backend.AckAsync(new CommandAck { CommandId = command.Id, Success = false, Result = "no verifier" }, ct);
                continue;
            }

            try
            {
                var verified = verifier.Verify(command.SignedPayload, command.Signature);
                // A genuine signature is not enough: the command must be for this PC, recent, and
                // delivered for the first time.
                var refusal = guard.Admit(verified, backend.AssignedEndpointId, DateTimeOffset.UtcNow);
                if (refusal is not null)
                {
                    logger.LogWarning("command {Id} {Reason}", command.Id, refusal);
                    await backend.AckAsync(new CommandAck { CommandId = command.Id, Success = false, Result = refusal }, ct);
                    continue;
                }

                // Sent again because the answer was lost: say what came of it, do not do it twice.
                var result = journal.ResultOf(command.Id, verified);
                if (result is null && verified.Kind == "restore" && !_options.SandboxMode)
                {
                    _working[command.Id] = 0;
                    _restores.Writer.TryWrite((command.Id, verified));
                    continue;
                }

                if (result is null)
                {
                    server ??= ManagementServerHere();
                    result = executor.Execute(verified, server, ServerUrls());
                    journal.Note(command.Id, verified, result);
                }

                await backend.AckAsync(
                    new CommandAck { CommandId = command.Id, Success = result.Success, Result = result.Detail },
                    ct);
            }
            catch (SignatureVerificationException ex)
            {
                logger.LogWarning("rejected unsigned/altered command {Id}: {Reason}", command.Id, ex.Message);
                await backend.AckAsync(
                    new CommandAck { CommandId = command.Id, Success = false, Result = "signature rejected" },
                    ct);
            }
        }

        return true;
    }

    /// <summary>Carries out restores as they come, several beside each other.</summary>
    private async Task RunRestoresAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var (id, command) in _restores.Reader.ReadAllAsync(ct))
            {
                ExecutionResult result;
                try
                {
                    result = await restore.RestoreAsync(id, command.Target, command.Args, ct);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogError(ex, "restoring {Path} failed", command.Target);
                    result = new ExecutionResult(false, ex.Message);
                }

                logger.LogInformation("restore {Path}: {Result}", command.Target, result.Success ? "done" : result.Detail);
                journal.Note(id, command, result);
                await backend.AckAsync(new CommandAck { CommandId = id, Success = result.Success, Result = result.Detail }, ct);
                _working.TryRemove(id, out _);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // stopping; the server sends unanswered orders again
        }
    }

    /// <summary>
    /// The server stopped answering: ask the local network where it is now. A home router gives the
    /// server a new address from time to time, which used to mean editing appsettings.json by hand.
    /// </summary>
    private async Task FindServerIfLostAsync(CancellationToken ct)
    {
        if (backend.UnreachableInARow < 2 || DateTimeOffset.UtcNow - _lastSearch < SearchInterval)
        {
            return;
        }

        _lastSearch = DateTimeOffset.UtcNow;
        if (_caFingerprint is null)
        {
            _note = "cannot search for the server: the CA certificate is missing (connect this PC again)";
            return;
        }

        var found = await ServerDiscovery.FindAsync(_caFingerprint, TimeSpan.FromSeconds(3), ct);
        if (found is null)
        {
            _note = "searching the network for the server; is Revenant running on the management server?";
            return;
        }

        _consolePort = found.ConsolePort;
        if (Uri.TryCreate(backend.BaseUrl, UriKind.Absolute, out var current)
            && current.Host == found.Address.ToString() && current.Port == found.AgentApiPort)
        {
            _note = $"the server at {found.Address} answers on the network but not on port {found.AgentApiPort}";
            return;
        }

        logger.LogInformation("found the server at its new address {Address}; reporting there from now on", found.Address);
        backend.Retarget(found.BackendUrl);
        vault.Retarget(found.VaultUrl);
        networkMonitor.UseServer(found.BackendUrl, found.VaultUrl);
        _note = null;
        try
        {
            AgentSettingsFile.SetServer(_settingsPath, found.BackendUrl, found.VaultUrl);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning("could not save the new server address: {Reason}", ex.Message);
        }
    }

    private string? ConsoleUrl() =>
        Uri.TryCreate(backend.BaseUrl, UriKind.Absolute, out var api) ? $"http://{api.Host}:{_consolePort}" : null;

    /// <summary>Where the agent reaches the management server now: agent API, vault and console.</summary>
    private string[] ServerUrls() =>
        ConsoleUrl() is { } console ? [backend.BaseUrl, vault.BaseUrl, console] : [backend.BaseUrl, vault.BaseUrl];

    /// <summary>
    /// The management server's processes, if it runs on this PC, so that no command stops it or
    /// moves its programs aside. When they cannot be listed, commands go ahead unguarded: the server
    /// is also kept out of the attribution, so it is not named as a suspect in the first place.
    /// </summary>
    private ManagementServer ManagementServerHere()
    {
        try
        {
            return ManagementServer.OnThisPc(ServerUrls());
        }
        catch (Exception ex)
        {
            logger.LogWarning("could not list the management server's processes on this PC: {Reason}", ex.Message);
            return ManagementServer.None;
        }
    }

    private void WriteStatus()
    {
        var consoleUrl = ConsoleUrl();
        try
        {
            AgentStatus.Write(_statusPath, new AgentStatus
            {
                UpdatedUtc = DateTimeOffset.UtcNow,
                Connected = backend.LastContact is not null && backend.UnreachableInARow == 0 && backend.Refused is null,
                LastContactUtc = backend.LastContact,
                LastError = backend.LastError,
                Refused = backend.Refused,
                BackendUrl = backend.BaseUrl,
                ConsoleUrl = consoleUrl,
                EndpointId = backend.AssignedEndpointId,
                Sandbox = _options.SandboxMode,
                ProtectedFolders = _options.ProtectedFolders,
                WaitingBatches = Directory.Exists(_options.SpoolDirectory)
                    ? Directory.EnumerateFiles(_options.SpoolDirectory, "*.json").Count()
                    : 0,
                Note = backend.UnreachableInARow > 0 ? _note : null,
                Backup = BackupNow(),
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogDebug(ex, "could not write {Path}", _statusPath);
        }
    }

    private bool Spool(EventBatch batch)
    {
        try
        {
            Directory.CreateDirectory(_options.SpoolDirectory);
            var file = Path.Combine(_options.SpoolDirectory, $"{Guid.NewGuid():N}.json");
            File.WriteAllText(file, System.Text.Json.JsonSerializer.Serialize(batch));
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "failed to spool batch");
            return false;
        }
    }

    private async Task ResendSpooledAsync(CancellationToken ct)
    {
        if (!Directory.Exists(_options.SpoolDirectory))
        {
            return;
        }

        // Oldest first, and a slice per cycle: after a long outage the backlog runs to hundreds of
        // batches, and sending them all at once kept the agent from fetching its commands for minutes.
        var backlog = Directory.GetFiles(_options.SpoolDirectory, "*.json")
            .OrderBy(File.GetLastWriteTimeUtc)
            .Take(ResendPerCycle);
        foreach (var file in backlog)
        {
            try
            {
                var batch = System.Text.Json.JsonSerializer.Deserialize<EventBatch>(
                    await File.ReadAllTextAsync(file, ct));
                if (batch is not null)
                {
                    // Spooled by an agent from before captured_at existed: the file's own time is when.
                    batch.CapturedAt ??= new DateTimeOffset(File.GetLastWriteTimeUtc(file), TimeSpan.Zero);
                }

                if (batch is not null && await backend.SendBatchAsync(batch, ct))
                {
                    File.Delete(file);
                }
            }
            catch (Exception ex) when (ex is IOException or System.Text.Json.JsonException)
            {
                logger.LogWarning(ex, "failed to resend spooled batch {File}", file);
            }
        }
    }
}
