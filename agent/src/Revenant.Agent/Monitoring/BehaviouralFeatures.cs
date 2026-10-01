namespace Revenant.Agent.Monitoring;

/// <summary>Behavioural features computed over one time window (the ransomware-in-progress signal).</summary>
public sealed record BehaviouralFeatures(
    double WriteRatePerSecond,
    double RenameRatePerSecond,
    double DeleteRatePerSecond,
    int DistinctExtensions,
    double MeanWriteEntropy,
    double HighEntropyWriteRatio,
    bool RecoveryInhibitObserved)
{
    /// <summary>Flattened vector for the behaviour model (matches ml window-feature ordering plus flags).</summary>
    public double[] ToVector() =>
    [
        WriteRatePerSecond,
        RenameRatePerSecond,
        DeleteRatePerSecond,
        DistinctExtensions,
        MeanWriteEntropy,
        HighEntropyWriteRatio,
        RecoveryInhibitObserved ? 1.0 : 0.0,
    ];
}
