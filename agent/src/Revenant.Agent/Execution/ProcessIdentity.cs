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

    /// <summary>True for a file in the Windows folder: never moved to quarantine (an interpreter such as powershell.exe).</summary>
    public static bool IsSystemFile(string path, string windowsDirectory)
    {
        if (string.IsNullOrEmpty(windowsDirectory) || !System.IO.Path.IsPathRooted(path))
        {
            return false;
        }

        var full = System.IO.Path.GetFullPath(path);
        var root = System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(windowsDirectory)) + System.IO.Path.DirectorySeparatorChar;
        return full.StartsWith(root, StringComparison.OrdinalIgnoreCase);
    }
}
