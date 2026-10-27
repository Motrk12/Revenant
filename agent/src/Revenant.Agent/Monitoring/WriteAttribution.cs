namespace Revenant.Agent.Monitoring;

/// <summary>One process's cumulative bytes written, as read at one moment.</summary>
public sealed record ProcessWriteSample(int Pid, string Image, string? Path, DateTimeOffset? StartedAt, ulong WriteBytes);

/// <summary>The process that wrote the most during a window, and how much it wrote.</summary>
public sealed record SuspectProcess(int Pid, string Image, string? Path, DateTimeOffset? StartedAt, ulong WriteBytes);

/// <summary>
/// Names the process behind a burst of writes. Windows' file watcher reports that a file changed but
/// never which process changed it, so the agent snapshots every process's cumulative write counter
/// each cycle; over the behaviour model's window, the process whose counter grew the most is the
/// writer. The agent itself (which uploads every changed file to the vault) is never named.
/// Pure logic over snapshots, so it is testable without real processes.
/// </summary>
public sealed class WriteAttribution(TimeSpan window, int selfPid)
{
    private readonly List<(DateTimeOffset At, Dictionary<int, ProcessWriteSample> ByPid)> _snapshots = [];

    public void Add(DateTimeOffset at, IEnumerable<ProcessWriteSample> samples)
    {
        var byPid = new Dictionary<int, ProcessWriteSample>();
        foreach (var s in samples)
        {
            byPid[s.Pid] = s;
        }

        _snapshots.Add((at, byPid));

        // Keep the newest snapshot at or before the window's start as the baseline; drop older ones.
        var cutoff = at - window;
        var baseline = _snapshots.FindLastIndex(s => s.At <= cutoff);
        if (baseline > 0)
        {
            _snapshots.RemoveRange(0, baseline);
        }
    }

    /// <summary>The heaviest writer between the window's start and the latest snapshot, or null.</summary>
    public SuspectProcess? Suspect()
    {
        if (_snapshots.Count < 2)
        {
            return null;
        }

        var baseline = _snapshots[0].ByPid;
        var latest = _snapshots[^1].ByPid;
        ProcessWriteSample? best = null;
        ulong bestDelta = 0;
        foreach (var (pid, now) in latest)
        {
            if (pid == selfPid || pid <= 4)
            {
                continue; // the agent itself; System Idle / System
            }

            // A process absent from the baseline, or a PID now held by another process, started
            // inside the window: everything it has written counts.
            var before = baseline.TryGetValue(pid, out var then) && SameProcess(then, now) ? then.WriteBytes : 0UL;
            if (now.WriteBytes <= before)
            {
                continue;
            }

            var delta = now.WriteBytes - before;
            if (delta > bestDelta)
            {
                bestDelta = delta;
                best = now;
            }
        }

        return best is null ? null : new SuspectProcess(best.Pid, best.Image, best.Path, best.StartedAt, bestDelta);
    }

    private static bool SameProcess(ProcessWriteSample a, ProcessWriteSample b) =>
        a.StartedAt == b.StartedAt && string.Equals(a.Image, b.Image, StringComparison.OrdinalIgnoreCase);
}
