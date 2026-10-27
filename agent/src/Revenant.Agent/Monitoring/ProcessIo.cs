using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Revenant.Agent.Monitoring;

/// <summary>
/// Reads every process's cumulative bytes written (GetProcessIoCounters), its full image path and its
/// start time, using only PROCESS_QUERY_LIMITED_INFORMATION. Processes that refuse even that
/// (protected system processes) are skipped.
/// </summary>
[SupportedOSPlatform("windows")]
public static class ProcessIo
{
    private const uint ProcessQueryLimitedInformation = 0x1000;

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessIoCounters(IntPtr process, out IoCounters counters);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(IntPtr process, out long creation, out long exit, out long kernel, out long user);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder name, ref int size);

    public static List<ProcessWriteSample> Snapshot()
    {
        var samples = new List<ProcessWriteSample>();
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                var handle = OpenProcess(ProcessQueryLimitedInformation, false, process.Id);
                if (handle == IntPtr.Zero)
                {
                    continue;
                }

                try
                {
                    if (!GetProcessIoCounters(handle, out var io))
                    {
                        continue;
                    }

                    DateTimeOffset? started = GetProcessTimes(handle, out var created, out _, out _, out _) && created > 0
                        ? DateTimeOffset.FromFileTime(created).ToUniversalTime()
                        : null;
                    string? path = null;
                    var buffer = new StringBuilder(1024);
                    var size = buffer.Capacity;
                    if (QueryFullProcessImageName(handle, 0, buffer, ref size))
                    {
                        path = buffer.ToString(0, size);
                    }

                    var image = path is not null ? System.IO.Path.GetFileName(path) : process.ProcessName + ".exe";
                    samples.Add(new ProcessWriteSample(process.Id, image, path, started, io.WriteTransferCount));
                }
                finally
                {
                    CloseHandle(handle);
                }
            }
        }

        return samples;
    }
}
