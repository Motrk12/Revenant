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
/// events + behavioural features to the backend over mutual TLS, and executes signed backend commands.
/// It observes and obeys; it never decides.
/// </summary>
public sealed class Worker(
    IOptions<AgentOptions> options,
    BackendClient backend,
    VaultClient vault,
    CommandExecutor executor,
    CommandVerification verification,
    FeatureExtractor featureExtractor,
    ProcessMonitor processMonitor,
    ILogger<Worker> logger) : BackgroundService
{
    private readonly AgentOptions _options = options.Value;
    private readonly ConcurrentQueue<FileChange> _changes = new();
    private readonly ConcurrentQueue<AgentEvent> _events = new();
    private readonly List<FileSystemWatcher> _watchers = [];

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation(
            "Revenant agent starting (sandbox={Sandbox}); watching {Count} folder(s)",
            _options.SandboxMode, _options.ProtectedFolders.Length);

        StartFileWatchers();
        processMonitor.Start();

        var interval = TimeSpan.FromSeconds(Math.Max(1, _options.BatchIntervalSeconds));
        using var timer = new PeriodicTimer(interval);
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await FlushAsync(processMonitor, stoppingToken);
                await ProcessCommandsAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "agent cycle failed");
            }
        }

        foreach (var watcher in _watchers)
        {
            watcher.Dispose();
        }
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
        double entropy = 0.0;
        long size = 0;
        if (kind is FileChangeKind.Created or FileChangeKind.Modified && File.Exists(path))
        {
            try
            {
                var bytes = File.ReadAllBytes(path);
                size = bytes.Length;
                entropy = Entropy.Normalised(bytes);
                // Push the current content as a new vault version (write-once; recovery picks an older
                // clean version). Fire-and-forget so the watcher thread is not blocked.
                _ = PushVersionAsync(path, bytes);
            }
            catch (IOException)
            {
                // File locked mid-write; skip this event's content capture.
            }
        }

        _changes.Enqueue(new FileChange(kind, path, DateTimeOffset.UtcNow, size, entropy));
    }

    private async Task PushVersionAsync(string path, byte[] bytes)
    {
        var sha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        var pushed = await vault.PushVersionAsync(_options.EndpointId, path, bytes, CancellationToken.None);
        if (pushed)
        {
            _events.Enqueue(new AgentEvent
            {
                Type = "file_version",
                Ts = DateTimeOffset.UtcNow,
                Payload = new() { ["path"] = path, ["sha256"] = sha, ["size_bytes"] = bytes.Length },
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
        var batch = new EventBatch
        {
            Hostname = Environment.MachineName,
            OsVersion = Environment.OSVersion.VersionString,
            AgentVersion = GetType().Assembly.GetName().Version?.ToString(),
        };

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

        if (changes.Count > 0 || processStarts.Count > 0)
        {
            var features = featureExtractor.Extract(
                changes, processStarts.Select(p => p.CommandLine), _options.FeatureWindowSeconds);
            batch.Features.Add(new FeatureSample { Kind = "behaviour", Values = features.ToVector() });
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

        foreach (var file in Directory.EnumerateFiles(_options.SpoolDirectory, "*.json"))
        {
            try
            {
                var batch = System.Text.Json.JsonSerializer.Deserialize<EventBatch>(
                    await File.ReadAllTextAsync(file, ct));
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
