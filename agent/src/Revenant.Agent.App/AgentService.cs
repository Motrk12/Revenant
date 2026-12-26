using System.Diagnostics;
using System.ServiceProcess;
using Microsoft.Win32;
using Revenant.Agent.Security;

namespace Revenant.Agent.App;

/// <summary>
/// The agent as a Windows service: it starts with Windows, runs without anyone signed in, and
/// restarts itself if it crashes. Installed by this window, never by hand.
/// </summary>
internal sealed class AgentService(string programDir)
{
    public const string Name = "RevenantAgent";
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(30);

    public string AgentExe => Path.Combine(programDir, "Revenant.Agent.exe");

    /// <summary>The service's state, or null when it is not installed.</summary>
    public ServiceControllerStatus? Status()
    {
        try
        {
            using var service = new ServiceController(Name);
            return service.Status;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>What still lets other programs on this PC change the agent, or null.</summary>
    public string? Weakness { get; private set; }

    /// <summary>Close the agent's folder to other programs: the service has every right on the PC, so
    /// nobody else may decide what it runs.</summary>
    public void Lock(string folder) => Weakness = new FolderLock(folder).Apply().Problem;

    /// <summary>Install the service for the agent in this folder, or point an existing one here.</summary>
    public void Install()
    {
        Lock(programDir);
        var verb = Status() is null ? "create" : "config";
        var args = new List<string> { verb, Name, "binPath=", $"\"{AgentExe}\"", "start=", "delayed-auto" };
        if (verb == "create")
        {
            args.AddRange(["DisplayName=", "Revenant Agent"]);
        }

        Sc(args);
        Sc(["description", Name, "Revenant protection agent: reports to the management server and carries out its signed commands."]);
        Sc(["failure", Name, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/30000"]);
    }

    /// <summary>True when the installed service runs the agent from another folder (or is missing).</summary>
    public bool NeedsInstall() =>
        InstalledExe() is not { } image || !string.Equals(Path.GetFullPath(image), Path.GetFullPath(AgentExe), StringComparison.OrdinalIgnoreCase);

    /// <summary>The program the installed service runs, or null when there is no service.</summary>
    public static string? InstalledExe()
    {
        using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{Name}");
        return (key?.GetValue("ImagePath") as string)?.Trim().Trim('"') is { Length: > 0 } image ? image : null;
    }

    public void Start()
    {
        using var service = new ServiceController(Name);
        if (service.Status is ServiceControllerStatus.Running or ServiceControllerStatus.StartPending)
        {
            return;
        }

        if (Path.GetDirectoryName(InstalledExe()) is { Length: > 0 } folder)
        {
            Lock(folder);
        }

        service.Start();
        service.WaitForStatus(ServiceControllerStatus.Running, Wait);
    }

    public void Stop()
    {
        using var service = new ServiceController(Name);
        if (service.Status is ServiceControllerStatus.Stopped)
        {
            return;
        }

        if (service.Status != ServiceControllerStatus.StopPending)
        {
            service.Stop();
        }

        service.WaitForStatus(ServiceControllerStatus.Stopped, Wait);
    }

    /// <summary>Restart so a changed setting takes effect; a stopped service stays stopped.</summary>
    public void Restart()
    {
        if (Status() is ServiceControllerStatus.Running or ServiceControllerStatus.StartPending)
        {
            Stop();
            Start();
        }
    }

    /// <summary>
    /// Copies of the agent started by hand in a window (the old way). Services run in session 0,
    /// so anything in a signed-in session is one of those, and would report twice beside the service.
    /// </summary>
    public static List<Process> AgentsInWindows() =>
        Process.GetProcessesByName("Revenant.Agent").Where(p => p.SessionId != 0).ToList();

    private static void Sc(IEnumerable<string> args)
    {
        var psi = new ProcessStartInfo("sc.exe")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
        };
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        using var sc = Process.Start(psi) ?? throw new InvalidOperationException("could not run sc.exe");
        var output = sc.StandardOutput.ReadToEnd();
        sc.WaitForExit();
        if (sc.ExitCode != 0)
        {
            throw new InvalidOperationException($"Windows refused to set up the service: {output.Trim()}");
        }
    }
}
