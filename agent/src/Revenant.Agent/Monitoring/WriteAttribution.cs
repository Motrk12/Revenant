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
    /// <summary>How far the heaviest writer must be ahead of the next to be named.</summary>
    private const double ClearLead = 1.5;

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

    /// <summary>
    /// The heaviest writer between <paramref name="since"/> (the window's start by default) and the
    /// latest snapshot, or null. Counting from the moment the files began to change leaves out what
    /// other programs wrote before. A process that wrote less than half of
    /// <paramref name="bytesInFolders"/>, the bytes that landed in the protected folders, cannot be the
    /// one that wrote them: the real writer has then already exited, and nobody is named rather than
    /// the wrong program. The same holds while two programs are about equally likely; the next cycle
    /// has more evidence. A process that has exited since is still a candidate, with what it was last
    /// seen to have written: leaving it out would put the blame on whoever is still running.
    ///
    /// Programs that write all the time, such as a browser or an editor, are told apart by their usual
    /// rate: what counts first is how much a process wrote beyond it. Only when that points at nobody
    /// is the total used, because an attacker may have been encrypting other folders at the same pace
    /// before it reached the protected ones.
    /// </summary>
    public SuspectProcess? Suspect(DateTimeOffset? since = null, long bytesInFolders = 0)
    {
        if (_snapshots.Count < 2)
        {
            return null;
        }

        var start = since is { } from ? _snapshots.FindLastIndex(s => s.At <= from) : 0;
        start = Math.Clamp(start, 0, _snapshots.Count - 2);
        var (baselineAt, baseline) = _snapshots[start];
        var latestAt = _snapshots[^1].At;
        var (oldestAt, oldest) = _snapshots[0];
        var history = (baselineAt - oldestAt).TotalSeconds;
        var elapsed = (latestAt - baselineAt).TotalSeconds;
        List<(ProcessWriteSample Process, ulong Total, ulong Unusual)> writers = [];
        Dictionary<(int, DateTimeOffset?, string), ProcessWriteSample> lastSeen = [];
        foreach (var s in _snapshots.Skip(start + 1).SelectMany(s => s.ByPid.Values))
        {
            lastSeen[(s.Pid, s.StartedAt, s.Image)] = s;
        }

        foreach (var now in lastSeen.Values)
        {
            var pid = now.Pid;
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

            var total = now.WriteBytes - before;
            var usual = 0.0;
            if (history > 0 && then is not null && before > 0 && oldest.TryGetValue(pid, out var first)
                && SameProcess(first, now) && then.WriteBytes > first.WriteBytes)
            {
                usual = (then.WriteBytes - first.WriteBytes) / history * elapsed;
            }

            writers.Add((now, total, usual >= total ? 0 : total - (ulong)usual));
        }

        var enough = (ulong)Math.Max(1, bytesInFolders / 2);
        return Leader(writers, w => w.Unusual, enough) ?? Leader(writers, w => w.Total, enough);
    }

    /// <summary>The process that leads by <paramref name="amount"/>, if it wrote enough and is clearly
    /// ahead of the next one.</summary>
    private static SuspectProcess? Leader(
        List<(ProcessWriteSample Process, ulong Total, ulong Unusual)> writers,
        Func<(ProcessWriteSample Process, ulong Total, ulong Unusual), ulong> amount, ulong enough)
    {
        var ranked = writers.Where(w => amount(w) >= enough).OrderByDescending(amount).Take(2).ToList();
        if (ranked.Count == 0 || (ranked.Count == 2 && amount(ranked[0]) < ClearLead * amount(ranked[1])))
        {
            return null;
        }

        var (p, total, _) = ranked[0];
        return new SuspectProcess(p.Pid, p.Image, p.Path, p.StartedAt, total);
    }

    private static bool SameProcess(ProcessWriteSample a, ProcessWriteSample b) =>
        a.StartedAt == b.StartedAt && string.Equals(a.Image, b.Image, StringComparison.OrdinalIgnoreCase);
}
