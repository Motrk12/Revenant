namespace Revenant.Agent.Monitoring;

/// <summary>
/// Turns a window of file changes and observed process command lines into behavioural features.
/// Pure and deterministic, so it is unit-tested directly.
/// </summary>
public sealed class FeatureExtractor
{
    private const double HighEntropyThreshold = 0.9;

    // Operations that destroy backups / inhibit recovery — a strong ransomware indicator (MITRE
    // T1490). Matched on the dangerous operation itself, so the executable prefix (vssadmin, wbadmin,
    // wmic, full path, or ".exe") does not matter.
    private static readonly string[] RecoveryInhibitIndicators =
    [
        "delete shadows",
        "resize shadowstorage",
        "shadowcopy delete",
        "delete catalog",
        "delete systemstatebackup",
        "recoveryenabled no",
        "bootstatuspolicy ignoreallfailures",
    ];

    public BehaviouralFeatures Extract(
        IReadOnlyCollection<FileChange> changes,
        IEnumerable<string> processCommandLines,
        double windowSeconds)
    {
        if (windowSeconds <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(windowSeconds));
        }

        int writes = 0, renames = 0, deletes = 0, entropyWrites = 0, highEntropy = 0;
        double entropySum = 0.0;
        var extensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var change in changes)
        {
            var ext = System.IO.Path.GetExtension(change.Path);
            if (!string.IsNullOrEmpty(ext))
            {
                extensions.Add(ext);
            }

            switch (change.Kind)
            {
                case FileChangeKind.Created:
                case FileChangeKind.Modified:
                    writes++;
                    if (change.WriteEntropy > 0)
                    {
                        entropySum += change.WriteEntropy;
                        entropyWrites++;
                        if (change.WriteEntropy >= HighEntropyThreshold)
                        {
                            highEntropy++;
                        }
                    }

                    break;
                case FileChangeKind.Renamed:
                    renames++;
                    break;
                case FileChangeKind.Deleted:
                    deletes++;
                    break;
            }
        }

        double meanEntropy = entropyWrites > 0 ? entropySum / entropyWrites : 0.0;
        double highRatio = entropyWrites > 0 ? (double)highEntropy / entropyWrites : 0.0;

        return new BehaviouralFeatures(
            WriteRatePerSecond: writes / windowSeconds,
            RenameRatePerSecond: renames / windowSeconds,
            DeleteRatePerSecond: deletes / windowSeconds,
            DistinctExtensions: extensions.Count,
            MeanWriteEntropy: meanEntropy,
            HighEntropyWriteRatio: highRatio,
            RecoveryInhibitObserved: DetectsRecoveryInhibit(processCommandLines));
    }

    public static bool DetectsRecoveryInhibit(IEnumerable<string> commandLines)
    {
        foreach (var raw in commandLines)
        {
            var line = raw.ToLowerInvariant();
            foreach (var indicator in RecoveryInhibitIndicators)
            {
                if (line.Contains(indicator, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
