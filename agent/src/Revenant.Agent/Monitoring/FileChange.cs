namespace Revenant.Agent.Monitoring;

public enum FileChangeKind
{
    Created,
    Modified,
    Renamed,
    Deleted,
}

/// <summary>
/// One observed file-system change within a protected folder. A rename names the path it came from,
/// and carries a write profile only when it hid a write (see <see cref="Renames"/>).
/// </summary>
public sealed record FileChange(
    FileChangeKind Kind,
    string Path,
    DateTimeOffset Timestamp,
    long SizeBytes = 0,
    WriteProfile Write = default,
    string? PreviousPath = null);

/// <summary>
/// Content that only shows up under a new name. Ransomware rewrites a file and renames it at once, and
/// many programs save through a temporary file they rename over the original. By the time the agent
/// handles the write, the file is gone from the path the write was reported for.
/// </summary>
public static class Renames
{
    /// <summary>
    /// Whether the renamed file holds a write the agent has not read: its content is not what was
    /// last read under the old name, and it was written moments ago. An old file that is merely given
    /// a new name was not written, and must not look like one to the behaviour model.
    /// </summary>
    public static bool HidAWrite(string sha256, string? lastRead, DateTimeOffset writtenAt, DateTimeOffset now) =>
        sha256 != lastRead && now - writtenAt <= TimeSpan.FromSeconds(BehaviourSequence.Length);
}
