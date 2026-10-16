namespace Revenant.Agent.Monitoring;

public enum FileChangeKind
{
    Created,
    Modified,
    Renamed,
    Deleted,
}

/// <summary>One observed file-system change within a protected folder.</summary>
public sealed record FileChange(
    FileChangeKind Kind,
    string Path,
    DateTimeOffset Timestamp,
    long SizeBytes = 0,
    WriteProfile Write = default);
