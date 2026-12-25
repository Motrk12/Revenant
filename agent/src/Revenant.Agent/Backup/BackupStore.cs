using System.Collections.Concurrent;
using Revenant.Agent.Monitoring;

namespace Revenant.Agent.Backup;

public enum PushOutcome
{
    Stored,

    /// <summary>The file no longer holds what was measured.</summary>
    Changed,

    /// <summary>The file is not there any more.</summary>
    Gone,

    /// <summary>Another program has it open for writing, or the agent may not read it.</summary>
    Unreadable,

    /// <summary>The server's disk is too full for it.</summary>
    NoRoom,

    /// <summary>The vault does not accept this PC.</summary>
    Refused,

    /// <summary>No answer, or none that says anything about this file.</summary>
    Unreachable,

    /// <summary>The vault has a problem with this one file.</summary>
    Rejected,
}

public readonly record struct PushResult(PushOutcome Outcome, string Detail = "");

/// <summary>Where copies go: the vault, or a stand-in in the tests.</summary>
public interface IBackupStore
{
    /// <param name="canWait">Part of the first backup, which must not take the last of the disk.</param>
    Task<PushResult> PushAsync(int endpointId, string path, string sha256, bool canWait, CancellationToken ct);

    /// <summary>Whether it answers at all: when it does, an upload that keeps breaking is about that
    /// one file, which must not hold up the others.</summary>
    Task<bool> AnswersAsync(CancellationToken ct);
}

/// <summary>One stored file the server has to be told about.</summary>
/// <param name="Found">Copied because it was there; otherwise because it changed.</param>
public sealed record BackupReport(string Path, FileMeasurement Content, StoredCopy Copy, string? PreviousPath, bool Found)
{
    public DateTimeOffset At { get; } = DateTimeOffset.UtcNow;
}

/// <summary>Stored files on their way into the next report.</summary>
public sealed class BackupReports
{
    private readonly ConcurrentQueue<BackupReport> _waiting = new();

    public void Add(BackupReport report) => _waiting.Enqueue(report);

    public List<BackupReport> Take(int most)
    {
        var taken = new List<BackupReport>();
        while (taken.Count < most && _waiting.TryDequeue(out var report))
        {
            taken.Add(report);
        }

        return taken;
    }
}

/// <summary>How long to wait for what. The tests use shorter times.</summary>
public sealed record BackupTiming
{
    /// <summary>A file written more recently than this is left to the watcher, which sees it change.</summary>
    public TimeSpan Settle { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>When to look at a file again that could not be read; the last one repeats.</summary>
    public TimeSpan[] ReadAgain { get; init; } =
        [TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(15), TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5)];

    /// <summary>How long to leave a vault alone that does not answer: this, then twice as long, ...</summary>
    public TimeSpan BackOff { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan LongestBackOff { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>When to go through the folders again: soon after files were still changing, later when
    /// some could not be copied, and regularly to catch anything that was missed.</summary>
    public TimeSpan Soon { get; init; } = TimeSpan.FromSeconds(65); // a little more than Settle
    public TimeSpan Later { get; init; } = TimeSpan.FromMinutes(20);
    public TimeSpan Regularly { get; init; } = TimeSpan.FromHours(6);

    /// <summary>How often to see whether something can go on.</summary>
    public TimeSpan Tick { get; init; } = TimeSpan.FromMilliseconds(250);
}

/// <summary>Leaves a vault that is in trouble alone for a while, longer each time.</summary>
internal sealed class BackOff(BackupTiming timing)
{
    private readonly object _gate = new();
    private int _failures;
    private DateTimeOffset _until;

    /// <summary>So many broken uploads of one file before asking whether it is only that file.</summary>
    public const int MostBroken = 3;

    /// <summary>What went wrong last, for a person; null while it works.</summary>
    public string? Problem { get; private set; }

    public TimeSpan Left(DateTimeOffset now)
    {
        lock (_gate)
        {
            return _until > now ? _until - now : TimeSpan.Zero;
        }
    }

    /// <summary>Returns true for the first failure in a row.</summary>
    public bool Failed(string problem)
    {
        lock (_gate)
        {
            Problem = problem;
            var now = DateTimeOffset.UtcNow;
            if (_until > now)
            {
                return false; // several uploads failed together: that is one failure
            }

            var wait = timing.BackOff * Math.Pow(2, Math.Min(_failures, 10));
            _until = now + (wait < timing.LongestBackOff ? wait : timing.LongestBackOff);
            return _failures++ == 0;
        }
    }

    public void Worked()
    {
        lock (_gate)
        {
            _failures = 0;
            _until = default;
            Problem = null;
        }
    }

    /// <summary>The outcomes that are about the vault rather than about one file, in words.</summary>
    public static string? ProblemOf(PushResult result) => result.Outcome switch
    {
        PushOutcome.NoRoom => "the server's backup disk is full",
        PushOutcome.Refused => "the server does not accept this PC's backups; connect it again with a new code",
        PushOutcome.Unreachable => "the server's vault does not answer",
        _ => null,
    };
}
