using System.Diagnostics;
using System.Runtime.InteropServices;
using Revenant.Agent.Monitoring;

namespace Revenant.Agent.Execution;

/// <summary>
/// The management server's own processes when it runs on this same PC (a demonstration or test
/// set-up), and the program files they run from. A terminate or quarantine aimed at one of them is
/// refused. On 18 December 2026 an agent that named the vault as the attacker stopped it, and the
/// server went down with it.
///
/// The processes above the server in the process tree count as the server too: a terminate stops
/// everything its target started, so stopping the launcher, or the small python.exe a virtual
/// environment starts first, would stop the server as well.
/// </summary>
public sealed record ManagementServer(IReadOnlySet<int> Pids, IReadOnlySet<string> Programs)
{
    /// <summary>The server runs on another machine: nothing on this PC is protected for its sake.</summary>
    public static ManagementServer None { get; } =
        new(new HashSet<int>(), new HashSet<string>(StringComparer.OrdinalIgnoreCase));

    public bool Owns(int pid) => Pids.Contains(pid);

    public bool RunsFrom(string path) => Programs.Contains(Normalise(path));

    /// <summary>
    /// The processes listening where the agent dials (<paramref name="urls"/> that point at this PC),
    /// with their ancestors and program files; <see cref="None"/> when the server is elsewhere.
    /// </summary>
    public static ManagementServer OnThisPc(params string[] urls)
    {
        var listeners = LocalServer.Pids(urls);
        if (listeners.Count == 0)
        {
            return None;
        }

        var pids = WithAncestors(listeners, ParentsOf(), StartTime);
        var programs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pid in pids)
        {
            if (ProgramOf(pid) is { } file)
            {
                programs.Add(Normalise(file));
            }
        }

        return new ManagementServer(pids, programs);
    }

    /// <summary>
    /// <paramref name="server"/> and every process above them. A parent that started after its
    /// child is not its parent any more (Windows reuses PIDs) and ends the walk, as does one whose
    /// start time cannot be read, so an unrelated program that took a dead parent's number is not
    /// protected by mistake.
    /// </summary>
    public static IReadOnlySet<int> WithAncestors(
        IReadOnlySet<int> server, IReadOnlyDictionary<int, int> parentOf, Func<int, DateTimeOffset?> startedAt)
    {
        var all = new HashSet<int>(server);
        foreach (var pid in server)
        {
            var child = pid;
            while (parentOf.TryGetValue(child, out var parent)
                   && parent > 4 // 0 is the idle process and 4 is System
                   && startedAt(parent) is { } parentStart
                   && startedAt(child) is { } childStart
                   && parentStart <= childStart
                   && all.Add(parent))
            {
                child = parent;
            }
        }

        return all;
    }

    private static string Normalise(string path)
    {
        var trimmed = path.Trim().Trim('"');
        try
        {
            return Path.IsPathRooted(trimmed) ? Path.GetFullPath(trimmed) : trimmed;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return trimmed;
        }
    }

    private static DateTimeOffset? StartTime(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return new DateTimeOffset(process.StartTime);
        }
        catch (Exception)
        {
            return null; // exited, or access denied
        }
    }

    private static string? ProgramOf(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return process.MainModule?.FileName;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>Every running process's parent, from one Toolhelp snapshot.</summary>
    private static Dictionary<int, int> ParentsOf()
    {
        const uint snapProcess = 0x2;
        var parents = new Dictionary<int, int>();
        var snapshot = CreateToolhelp32Snapshot(snapProcess, 0);
        if (snapshot == IntPtr.Zero || snapshot == new IntPtr(-1))
        {
            return parents;
        }

        try
        {
            var entry = new ProcessEntry32 { Size = (uint)Marshal.SizeOf<ProcessEntry32>() };
            for (var more = Process32First(snapshot, ref entry); more; more = Process32Next(snapshot, ref entry))
            {
                parents[(int)entry.ProcessId] = (int)entry.ParentProcessId;
            }
        }
        finally
        {
            CloseHandle(snapshot);
        }

        return parents;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry32
    {
        public uint Size;
        public uint Usage;
        public uint ProcessId;
        public IntPtr DefaultHeapId;
        public uint ModuleId;
        public uint Threads;
        public uint ParentProcessId;
        public int PriorityClassBase;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string ExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

    [DllImport("kernel32.dll", EntryPoint = "Process32FirstW", CharSet = CharSet.Unicode)]
    private static extern bool Process32First(IntPtr snapshot, ref ProcessEntry32 entry);

    [DllImport("kernel32.dll", EntryPoint = "Process32NextW", CharSet = CharSet.Unicode)]
    private static extern bool Process32Next(IntPtr snapshot, ref ProcessEntry32 entry);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
}
