using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Revenant.Agent.Communication;
using Revenant.Agent.Configuration;
using Revenant.Agent.Execution;
using Revenant.Agent.Monitoring;

namespace Revenant.Agent;

/// <summary>
/// The endpoint agent. Watches protected folders, pushes a vault version of each changed file, streams
/// events + the behaviour model's write sequence to the backend over mutual TLS, and executes signed
/// backend commands.
/// It observes and obeys; it never decides.
/// </summary>
public sealed class Worker(
    IOptions<AgentOptions> options,
    BackendClient backend,
    VaultClient vault,
    CommandExecutor executor,
    CommandVerification verification,
    ProcessMonitor processMonitor,
    NetworkMonitor networkMonitor,
    ILogger<Worker> logger) : BackgroundService
{
    private readonly AgentOptions _options = options.Value;
    private readonly string _settingsPath = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
    private readonly string _statusPath = Path.Combine(AppContext.BaseDirectory, AgentStatus.FileName);

    private const int ResendPerCycle = 25;

    // Re-finding the server after its address changes: only servers carrying this agent's own CA.
    private static readonly TimeSpan SearchInterval = TimeSpan.FromSeconds(30);
    private string? _caFingerprint;
    private DateTimeOffset _lastSearch = DateTimeOffset.MinValue;
    private int _consolePort = 8000;
    private string? _note;

    private readonly ConcurrentQueue<FileChange> _changes = new();
    private readonly ConcurrentQueue<AgentEvent> _events = new();
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly BehaviourSequence _behaviour = new();

    // Who did the writing: every process's write counter over the behaviour model's window.
    private readonly WriteAttribution _writes = new(TimeSpan.FromSeconds(BehaviourSequence.Length), Environment.ProcessId);

    // Windows often raises two Changed events for one save. Counting both would double the blocks
    // the behaviour model sees and push a duplicate vault version, so identical content seen again
    // for the same path within this interval is ignored.
    private static readonly TimeSpan DuplicateWindow = TimeSpan.FromSeconds(2);
    private readonly Dictionary<string, (string Sha256, DateTimeOffset At)> _lastContent =
        new(StringComparer.OrdinalIgnoreCase);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation(
            "Revenant agent starting (sandbox={Sandbox}); watching {Count} folder(s)",
            _options.SandboxMode, _options.ProtectedFolders.Length);

        _caFingerprint = ServerDiscovery.CaFingerprint(_options.CaCertPath);

        // Learn the endpoint id before anything is backed up: versions filed under the wrong id are
        // invisible to recovery. If the backend is unreachable, the first batch that lands teaches it.
        await backend.SendBatchAsync(NewBatch(), stoppingToken);
        WriteStatus();

        StartFileWatchers();
        processMonitor.Start();
        networkMonitor.Start();

        var interval = TimeSpan.FromSeconds(Math.Max(1, _options.BatchIntervalSeconds));
        using var timer = new PeriodicTimer(interval);
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await FlushAsync(processMonitor, stoppingToken);
                await ProcessCommandsAsync(stoppingToken);
                await FindServerIfLostAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "agent cycle failed");
            }

            WriteStatus();
        }

        foreach (var watcher in _watchers)
        {
            watcher.Dispose();
        }

        networkMonitor.Dispose();
    }

    private void StartFileWatchers()
    {
        foreach (var folder in _options.ProtectedFolders)
        {
            if (!Directory.Exists(folder))
            {
                logger.LogWarning("protected folder does not exist: {Folder}", folder);
                continue;
            }

            var watcher = new FileSystemWatcher(folder)
            {
                IncludeSubdirectories = true,
                EnableRaisingEvents = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
            };
            watcher.Created += (_, e) => OnChanged(FileChangeKind.Created, e.FullPath);
            watcher.Changed += (_, e) => OnChanged(FileChangeKind.Modified, e.FullPath);
            watcher.Deleted += (_, e) => OnChanged(FileChangeKind.Deleted, e.FullPath);
            watcher.Renamed += (_, e) => OnChanged(FileChangeKind.Renamed, e.FullPath);
            _watchers.Add(watcher);
        }
    }

    private void OnChanged(FileChangeKind kind, string path)
    {
        var now = DateTimeOffset.UtcNow;
        long size = 0;
        WriteProfile write = default;
        if (kind is FileChangeKind.Created or FileChangeKind.Modified && File.Exists(path))
        {
            try
            {
                var bytes = File.ReadAllBytes(path);
                var sha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
                if (IsDuplicate(path, sha, now))
                {
                    return;
                }

                size = bytes.Length;
                write = Entropy.Blocks(bytes, BehaviourSequence.HighEntropyThreshold);
                // Push the current content as a new vault version (write-once; recovery picks an older
                // clean version). Fire-and-forget so the watcher thread is not blocked.
                _ = PushVersionAsync(path, bytes, sha, write);
            }
            catch (IOException)
            {
                // File locked mid-write; skip this event's content capture.
            }
        }

        _changes.Enqueue(new FileChange(kind, path, now, size, write));
    }

    private bool IsDuplicate(string path, string sha256, DateTimeOffset now)
    {
        lock (_lastContent)
        {
            if (_lastContent.TryGetValue(path, out var last) && last.Sha256 == sha256 && now - last.At < DuplicateWindow)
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

    private async Task PushVersionAsync(string path, byte[] bytes, string sha, WriteProfile write)
    {
        var endpointId = backend.AssignedEndpointId > 0 ? backend.AssignedEndpointId : _options.EndpointId;
        var pushed = await vault.PushVersionAsync(endpointId, path, bytes, CancellationToken.None);
        if (pushed)
        {
            _events.Enqueue(new AgentEvent
            {
                Type = "file_version",
                Ts = DateTimeOffset.UtcNow,
                Payload = new()
                {
                    ["path"] = path,
                    ["sha256"] = sha,
                    ["size_bytes"] = bytes.Length,
                    // Lets recovery tell the attacker's encrypted output from a clean version.
                    ["high_entropy_ratio"] = write.Blocks > 0
                        ? Math.Round((double)write.HighEntropyBlocks / write.Blocks, 3)
                        : 0.0,
                },
            });
        }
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

        while (_events.TryDequeue(out var evt))
        {
            batch.Events.Add(evt);
        }

        foreach (var change in changes)
        {
            batch.Events.Add(new AgentEvent
            {
                Type = "file",
                Ts = change.Timestamp,
                Payload = new() { ["path"] = change.Path, ["kind"] = change.Kind.ToString() },
            });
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
            _writes.Add(DateTimeOffset.UtcNow, ProcessIo.Snapshot());
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "process write counters unavailable this cycle");
        }

        // Sent every cycle while any of the last 30 seconds saw writes, so an attack is seen at several
        // positions in the window as it slides, not only in the batch where it began. It names the
        // process that wrote the most in that span: the one the backend stops if the score is high.
        _behaviour.Add(changes);
        var sequence = _behaviour.Snapshot(DateTimeOffset.UtcNow);
        if (sequence is not null)
        {
            var suspect = _writes.Suspect();
            batch.Features.Add(new FeatureSample
            {
                Kind = "behaviour",
                Values = sequence,
                Suspect = suspect is null ? null : new SuspectProcessDto
                {
                    Pid = suspect.Pid,
                    Image = suspect.Image,
                    Path = suspect.Path,
                    StartedAt = suspect.StartedAt,
                    WriteBytes = suspect.WriteBytes,
                },
            });
        }

        // Finished network flows the sensor captured this cycle: one network feature sample each, so
        // the model classifies the PC's real traffic the same way it classifies the replayed fixtures.
        foreach (var flowSample in networkMonitor.DrainCompleted())
        {
            batch.Features.Add(flowSample);
        }

        if (batch.Events.Count == 0 && batch.Features.Count == 0)
        {
            return;
        }

        var sent = await backend.SendBatchAsync(batch, ct);
        if (!sent)
        {
            Spool(batch);
        }
        else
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

    private async Task ProcessCommandsAsync(CancellationToken ct)
    {
        var verifier = verification.Verifier;
        var commands = await backend.GetCommandsAsync(ct);
        foreach (var command in commands)
        {
            if (verifier is null)
            {
                logger.LogWarning("no command public key installed; rejecting command {Id}", command.Id);
                await backend.AckAsync(new CommandAck { CommandId = command.Id, Success = false, Result = "no verifier" }, ct);
                continue;
            }

            try
            {
                var verified = verifier.Verify(command.SignedPayload, command.Signature);
                var result = executor.Execute(verified);
                await backend.AckAsync(
                    new CommandAck { CommandId = command.Id, Success = result.Success, Result = result.Detail },
                    ct);
            }
            catch (Security.SignatureVerificationException ex)
            {
                logger.LogWarning("rejected unsigned/altered command {Id}: {Reason}", command.Id, ex.Message);
                await backend.AckAsync(
                    new CommandAck { CommandId = command.Id, Success = false, Result = "signature rejected" },
                    ct);
            }
        }
    }

    /// <summary>
    /// The server stopped answering: ask the local network where it is now. A home router gives the
    /// laptop a new address from time to time, which used to mean editing appsettings.json by hand.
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
            _note = "searching the network for the server; is Revenant running on the server laptop?";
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

    private void WriteStatus()
    {
        var consoleUrl = Uri.TryCreate(backend.BaseUrl, UriKind.Absolute, out var api)
            ? $"http://{api.Host}:{_consolePort}"
            : null;
        try
        {
            AgentStatus.Write(_statusPath, new AgentStatus
            {
                UpdatedUtc = DateTimeOffset.UtcNow,
                Connected = backend.LastContact is not null && backend.UnreachableInARow == 0,
                LastContactUtc = backend.LastContact,
                LastError = backend.LastError,
                BackendUrl = backend.BaseUrl,
                ConsoleUrl = consoleUrl,
                EndpointId = backend.AssignedEndpointId,
                Sandbox = _options.SandboxMode,
                ProtectedFolders = _options.ProtectedFolders,
                WaitingBatches = Directory.Exists(_options.SpoolDirectory)
                    ? Directory.EnumerateFiles(_options.SpoolDirectory, "*.json").Count()
                    : 0,
                Note = backend.UnreachableInARow > 0 ? _note : null,
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogDebug(ex, "could not write {Path}", _statusPath);
        }
    }

    private void Spool(EventBatch batch)
    {
        try
        {
            Directory.CreateDirectory(_options.SpoolDirectory);
            var file = Path.Combine(_options.SpoolDirectory, $"{Guid.NewGuid():N}.json");
            File.WriteAllText(file, System.Text.Json.JsonSerializer.Serialize(batch));
        }
        catch (IOException ex)
        {
            logger.LogWarning(ex, "failed to spool batch");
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
