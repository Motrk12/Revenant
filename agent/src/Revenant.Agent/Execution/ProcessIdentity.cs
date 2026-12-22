using System.Globalization;
using System.Text.Json;

namespace Revenant.Agent.Execution;

/// <summary>
/// Checks, before a kill, that a PID still belongs to the program the backend meant. Windows reuses
/// PIDs, so a terminate issued for "pid:4821" must not land on whatever started under 4821 since.
/// The expected program name and start time arrive signed inside the command's args.
/// </summary>
public static class ProcessIdentity
{
    /// <summary>Why the running process is not the one meant, or null when it matches (or no guard was sent).</summary>
    public static string? Mismatch(JsonElement args, string processName, DateTimeOffset? startedAt)
    {
        if (args.ValueKind != JsonValueKind.Object)
        {
            return null; // a command from before the guard existed
        }

        if (args.TryGetProperty("image", out var image) && image.ValueKind == JsonValueKind.String)
        {
            var expected = Path.GetFileNameWithoutExtension(image.GetString() ?? "");
            if (expected.Length > 0 && !string.Equals(expected, processName, StringComparison.OrdinalIgnoreCase))
            {
                return $"now belongs to {processName}, not {expected}";
            }
        }

        if (args.TryGetProperty("started_at", out var started) && started.ValueKind == JsonValueKind.String
            && DateTimeOffset.TryParse(started.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var expectedStart)
            && startedAt is { } actual
            && Math.Abs((actual - expectedStart).TotalSeconds) > 2)
        {
            return "was started at a different time (the PID was reused)";
        }

        return null;
    }

    /// <summary>
    /// Programs that run other programs' code. A script attacker, such as the ransomware simulator,
    /// runs as python.exe, so quarantining its program would move the interpreter itself and break
    /// every Python program on the PC, the management server too when it shares the machine (which
    /// happened on 18 December 2026). The process is still stopped; only the file stays. Kept in step
    /// with script_hosts in the backend's config.py, which no longer asks for such a quarantine.
    /// </summary>
    public static readonly IReadOnlySet<string> ScriptHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "python.exe", "pythonw.exe", "py.exe", "pyw.exe", "node.exe", "powershell.exe", "pwsh.exe",
        "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "java.exe", "javaw.exe", "dotnet.exe",
        "ruby.exe", "perl.exe", "php.exe", "bash.exe", "wsl.exe",
    };

    /// <summary>True when <paramref name="path"/> names an interpreter (see <see cref="ScriptHosts"/>). Windows paths, on any OS.</summary>
    public static bool IsScriptHost(string path) =>
        ScriptHosts.Contains(path.Trim().Split('\\', '/')[^1]);

    /// <summary>True for a file in the Windows folder: never moved to quarantine (an interpreter such as powershell.exe).</summary>
    public static bool IsSystemFile(string path, string windowsDirectory) => IsUnderAny(path, [windowsDirectory]);

    /// <summary>
    /// True for a file under any of <paramref name="roots"/>. Quarantine passes the Windows folder
    /// and both Program Files folders: installed software only an administrator can write. A false
    /// positive once named msedgewebview2.exe and docker.exe; moving those would break the PC, while
    /// stopping the process is undone by starting it again.
    /// </summary>
    public static bool IsUnderAny(string path, IEnumerable<string> roots)
    {
        if (!System.IO.Path.IsPathRooted(path))
        {
            return false;
        }

        var full = System.IO.Path.GetFullPath(path);
        return roots.Where(r => !string.IsNullOrEmpty(r)).Any(r =>
            full.StartsWith(
                System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(r)) + System.IO.Path.DirectorySeparatorChar,
                StringComparison.OrdinalIgnoreCase));
    }
}
