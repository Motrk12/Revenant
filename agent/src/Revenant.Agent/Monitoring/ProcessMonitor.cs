using System.Collections.Concurrent;
using System.Management;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;

namespace Revenant.Agent.Monitoring;

public sealed record ProcessStart(int Pid, int ParentPid, string Image, string CommandLine);

/// <summary>
/// Watches for process starts via WMI, recording each new process's image, parent and command line.
/// The recent command lines feed the feature extractor's recovery-inhibit detection (vssadmin etc.).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ProcessMonitor : IDisposable
{
    private readonly ILogger<ProcessMonitor> _logger;
    private readonly ConcurrentQueue<ProcessStart> _starts = new();
    private ManagementEventWatcher? _watcher;

    public ProcessMonitor(ILogger<ProcessMonitor> logger) => _logger = logger;

    public void Start()
    {
        try
        {
            var query = new WqlEventQuery(
                "__InstanceCreationEvent",
                TimeSpan.FromSeconds(1),
                "TargetInstance isa 'Win32_Process'");
            _watcher = new ManagementEventWatcher(query);
            _watcher.EventArrived += OnProcessStarted;
            _watcher.Start();
        }
        catch (Exception ex)
        {
            // WMI may be unavailable (e.g. non-Windows CI); process monitoring is best-effort.
            _logger.LogWarning(ex, "process monitoring unavailable");
        }
    }

    private void OnProcessStarted(object sender, EventArrivedEventArgs e)
    {
        using var target = (ManagementBaseObject)e.NewEvent["TargetInstance"];
        var start = new ProcessStart(
            Pid: Convert.ToInt32(target["ProcessId"] ?? 0),
            ParentPid: Convert.ToInt32(target["ParentProcessId"] ?? 0),
            Image: target["Name"]?.ToString() ?? "",
            CommandLine: target["CommandLine"]?.ToString() ?? "");
        _starts.Enqueue(start);
    }

    /// <summary>Drain the process starts observed since the last call.</summary>
    public IReadOnlyList<ProcessStart> Drain()
    {
        var items = new List<ProcessStart>();
        while (_starts.TryDequeue(out var start))
        {
            items.Add(start);
        }

        return items;
    }

    public void Dispose()
    {
        _watcher?.Stop();
        _watcher?.Dispose();
    }
}
