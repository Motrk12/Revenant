using System.Diagnostics;

namespace Revenant.Agent.App;

/// <summary>
/// Updates the agent that is installed on this PC with the program in the folder this window was
/// opened from. Only program files change: the settings, the certificate, the reports that wait and
/// the list of stored files stay. If a file cannot be replaced, everything is put back as it was.
/// </summary>
internal sealed class AgentUpdate
{
    private const string Agent = "Revenant.Agent.exe";
    private const string Staging = "update.new";
    private const string Previous = "update.old";

    private static readonly string[] KeptFiles =
        ["appsettings.json", "status.json", "stored-files.jsonl", "done-commands.json", "seen-commands.json", "protected-folders.json", "isolated.json"];

    private static readonly string[] KeptFolders = ["certs", "logs", "spool", "quarantine", "restoring", Staging];

    private AgentUpdate(string from, string to)
    {
        From = from;
        To = to;
    }

    public string From { get; }

    /// <summary>The folder the installed agent runs from.</summary>
    public string To { get; }

    public Version? NewVersion => VersionOf(Path.Combine(From, Agent));

    /// <summary>Null when it cannot be told, for example after an update that was cut short.</summary>
    public Version? InstalledVersion => VersionOf(Path.Combine(To, Agent));

    public bool IsNewer => NewVersion is { } mine && (InstalledVersion is not { } theirs || mine > theirs);

    /// <summary>The agent this folder could update: one that is installed somewhere else and is
    /// connected to a server.</summary>
    public static AgentUpdate? Find(string programDir, string? installedExe)
    {
        if (installedExe is null || Path.GetDirectoryName(Path.GetFullPath(installedExe)) is not { } installed)
        {
            return null;
        }

        var here = Path.TrimEndingDirectorySeparator(Path.GetFullPath(programDir));
        return !string.Equals(here, installed, StringComparison.OrdinalIgnoreCase)
               && File.Exists(Path.Combine(installed, "certs", "agent.pfx"))
            ? new AgentUpdate(here, installed)
            : null;
    }

    /// <summary>Replace the program files. The service must be stopped.</summary>
    /// <exception cref="IOException">Nothing has changed.</exception>
    public void ReplaceFiles()
    {
        CleanUp();
        var staging = Path.Combine(To, Staging);
        var previous = Path.Combine(To, $"{Previous}-{DateTime.UtcNow:yyyyMMddHHmmssfff}");
        var files = Files();
        try
        {
            // Everything is on the disk before the first file is touched, so a full disk or a broken
            // download changes nothing, and what follows is only renaming.
            foreach (var file in files)
            {
                CopyTo(Path.Combine(From, file), Path.Combine(staging, file));
            }

            Swap(files, staging, previous);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new IOException($"The update did not work and nothing was changed: {ex.Message} Close other Revenant Agent windows and try again.", ex);
        }
        finally
        {
            CleanUp();
        }
    }

    /// <summary>The program files, the agent itself last: until then the installed version counts as the
    /// old one, and an update that was cut short is offered again.</summary>
    private List<string> Files() =>
    [
        .. Directory.EnumerateFiles(From, "*", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(From, f))
            .Where(f => !KeptFiles.Contains(f, StringComparer.OrdinalIgnoreCase)
                        && !KeptFolders.Contains(f.Split(Path.DirectorySeparatorChar)[0], StringComparer.OrdinalIgnoreCase))
            .OrderBy(f => f.Equals(Agent, StringComparison.OrdinalIgnoreCase)),
    ];

    private void Swap(List<string> files, string staging, string previous)
    {
        var done = new Stack<Action>(); // how to take back what was done
        try
        {
            foreach (var file in files)
            {
                string target = Path.Combine(To, file), old = Path.Combine(previous, file), fresh = Path.Combine(staging, file);
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                if (File.Exists(target))
                {
                    // Renaming works even for a program that is still open, where overwriting does not.
                    Directory.CreateDirectory(Path.GetDirectoryName(old)!);
                    File.Move(target, old);
                    done.Push(() => File.Move(old, target));
                }

                File.Move(fresh, target);
                done.Push(() => File.Move(target, fresh));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            while (done.TryPop(out var takeBack))
            {
                takeBack();
            }

            throw;
        }
    }

    private static void CopyTo(string from, string to)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(to)!);
        File.Copy(from, to, overwrite: true);
        if (new FileInfo(from).Length != new FileInfo(to).Length)
        {
            throw new IOException($"{Path.GetFileName(from)} was not copied completely.");
        }
    }

    /// <summary>Delete what an update leaves behind. A program that is still open cannot be deleted yet;
    /// the next update does that.</summary>
    private void CleanUp()
    {
        foreach (var folder in Directory.EnumerateDirectories(To, Previous + "-*").Append(Path.Combine(To, Staging)))
        {
            try
            {
                if (Directory.Exists(folder))
                {
                    Directory.Delete(folder, recursive: true);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // in use
            }
        }
    }

    private static Version? VersionOf(string exe) =>
        File.Exists(exe) && Version.TryParse(FileVersionInfo.GetVersionInfo(exe).FileVersion, out var version) ? version : null;
}
