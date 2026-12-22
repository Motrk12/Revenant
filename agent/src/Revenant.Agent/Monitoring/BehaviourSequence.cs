namespace Revenant.Agent.Monitoring;

/// <summary>
/// Builds the behaviour model's input: the last 30 one-second windows of writes, 4 features each,
/// computed as ml/src/revenant_ml/datasets/ransap.py computes them from the RanSAP traces. A write
/// operation there is one 4 KB block, so a file write counts as its number of blocks, and each
/// block carries its own entropy. Not thread-safe: the worker adds and snapshots from one loop.
/// </summary>
public sealed class BehaviourSequence
{
    /// <summary>sequence_length in the behaviour model card.</summary>
    public const int Length = 30;

    /// <summary>window_seconds in the behaviour model card.</summary>
    public const double WindowSeconds = 1.0;

    /// <summary>A block at or above this normalised entropy counts as high-entropy (ransap.HIGH_ENTROPY).</summary>
    public const double HighEntropyThreshold = 0.9;

    /// <summary>
    /// The least activity (mean write_ops_log over the 30 windows) worth a verdict. RanSAP recorded
    /// whole disks, so even its quiet moments carry Windows' own writes; an agent watching one folder
    /// sees far less, and the model scores such near-empty sequences arbitrarily (a single text save
    /// scored 0.60). About 4% of the model's test sequences are quieter than this; dropping them
    /// moves its test recall from 0.87 to 0.83 and its false-positive rate from 0.088 to 0.071.
    /// </summary>
    public const double MinActivity = 1.0;

    private readonly Dictionary<long, Window> _windows = [];
    private readonly double _minActivity;

    public BehaviourSequence(double minActivity = MinActivity)
    {
        _minActivity = minActivity;
    }

    private sealed class Window
    {
        public long Ops;
        public double EntropySum;
        public long High;
        public long Bytes;
    }

    public void Add(IEnumerable<FileChange> changes)
    {
        foreach (var change in changes)
        {
            if (change.Kind is FileChangeKind.Deleted || change.Write.Blocks == 0)
            {
                continue; // a plain rename or delete writes no content; an unreadable file has no blocks
            }

            var second = change.Timestamp.ToUnixTimeSeconds();
            if (!_windows.TryGetValue(second, out var window))
            {
                window = new Window();
                _windows[second] = window;
            }

            window.Ops += change.Write.Blocks;
            window.EntropySum += change.Write.EntropySum;
            window.High += change.Write.HighEntropyBlocks;
            window.Bytes += change.SizeBytes;
        }
    }

    /// <summary>When the writes still inside the window began and how many bytes they were, or null.</summary>
    public (DateTimeOffset Since, long Bytes)? Writes(DateTimeOffset now)
    {
        var recent = _windows.Where(w => w.Key >= now.ToUnixTimeSeconds() - Length).ToList();
        return recent.Count == 0
            ? null
            : (DateTimeOffset.FromUnixTimeSeconds(recent.Min(w => w.Key)), recent.Sum(w => w.Value.Bytes));
    }

    /// <summary>
    /// The 30 complete seconds before <paramref name="now"/>, oldest first, or null when they are
    /// quieter than <see cref="MinActivity"/>: training skipped idle sequences, and the model has no
    /// meaningful verdict for nearly idle ones either.
    /// </summary>
    public double[][]? Snapshot(DateTimeOffset now)
    {
        var end = now.ToUnixTimeSeconds(); // exclusive: the current second is still filling
        var start = end - Length;
        foreach (var stale in _windows.Keys.Where(k => k < start).ToList())
        {
            _windows.Remove(stale);
        }

        var rows = new double[Length][];
        var activity = 0.0;
        for (var i = 0; i < Length; i++)
        {
            if (_windows.TryGetValue(start + i, out var window) && window.Ops > 0)
            {
                rows[i] = Features(window);
                activity += rows[i][0];
            }
            else
            {
                rows[i] = [0.0, 0.0, 0.0, 0.0];
            }
        }

        return activity > 0 && activity / Length >= _minActivity ? rows : null;
    }

    // In ransap.FEATURES order. Every RanSAP write is a whole block, so bytes written are blocks x
    // 4 KB rather than the file's length.
    private static double[] Features(Window w) =>
    [
        Math.Log(1 + w.Ops / WindowSeconds),
        Math.Log(1 + w.Ops * (double)Entropy.BlockSize / WindowSeconds),
        w.EntropySum / w.Ops,
        (double)w.High / w.Ops,
    ];
}
