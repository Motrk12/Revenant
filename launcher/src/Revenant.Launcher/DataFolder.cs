using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace Revenant.Launcher;

/// <summary>
/// Where the database, the vault and the logs are: --data, else DATA_DIR in infra\.env, else
/// %LOCALAPPDATA%\Revenant. <see cref="Move"/> takes them to another folder or disk.
/// </summary>
public static class DataFolder
{
    public const string Setting = "DATA_DIR";

    /// <summary>What the vault keeps free on its disk before it refuses new versions.</summary>
    private const long Reserve = 1L << 30;

    private static readonly EnumerationOptions Everything = new() { RecurseSubdirectories = true, AttributesToSkip = 0 };

    /// <summary>The folder for this start. One that was chosen once and is missing now is not created:
    /// Revenant would start empty, and it would look as if every incident and backup were gone.</summary>
    public static string Choose(string? option, IReadOnlyDictionary<string, string> env)
    {
        if (option is not null)
        {
            return Path.GetFullPath(option);
        }

        if (!env.TryGetValue(Setting, out var saved) || saved.Length == 0)
        {
            return Paths.DefaultDataDir();
        }

        if (!Path.IsPathFullyQualified(saved))
        {
            throw new LaunchException($"{Setting} in infra\\.env must be a full path such as D:\\Revenant, not \"{saved}\".");
        }

        return Directory.Exists(saved)
            ? Path.TrimEndingDirectorySeparator(Path.GetFullPath(saved))
            : throw new LaunchException(
                $"The data folder {saved} is not there ({Setting} in infra\\.env). Is its disk connected?\n"
                + "  Nothing was started: without that folder Revenant would begin empty. If you do want that, create the folder first.");
    }

    /// <summary>Only the person who runs Revenant, administrators and Windows itself get in. The folder in
    /// the user's profile is like that already; on another disk every user could change the backups.</summary>
    public static void Protect(string folder)
    {
        var access = new DirectorySecurity();
        access.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var who in new[]
                 {
                     WindowsIdentity.GetCurrent().User!,
                     new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                     new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                 })
        {
            access.AddAccessRule(new FileSystemAccessRule(who, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        }

        new DirectoryInfo(folder).SetAccessControl(access);
    }

    /// <summary>
    /// Copy everything, read the copy back and compare it, switch over with <paramref name="save"/>, and
    /// only then delete the old folder. Whatever goes wrong before that, the old folder is untouched and
    /// still the one in use.
    /// </summary>
    /// <returns>How many files and bytes there were, and what is left of the old folder, if anything.</returns>
    public static (int Files, long Bytes, string? Left) Move(
        string from, string to, bool keepOld, Action<string> save, Action<string> say)
    {
        from = Path.TrimEndingDirectorySeparator(Path.GetFullPath(from));
        to = CheckTarget(from, to);

        // A database that is open for writing cannot be opened like this, and nothing can open it for
        // writing while this is held: Revenant is not running, and cannot be started in the meantime.
        using var database = OpenAlone(Path.Combine(from, "revenant.db"));
        using var index = File.Exists(Path.Combine(from, "vault", "index.db")) ? OpenAlone(Path.Combine(from, "vault", "index.db")) : null;

        var files = new DirectoryInfo(from).EnumerateFiles("*", Everything).ToList();
        var bytes = files.Sum(f => f.Length);
        var free = new DriveInfo(Path.GetPathRoot(to)!).AvailableFreeSpace;
        if (free < bytes + Reserve)
        {
            throw new LaunchException($"There is not enough room for it: {Size(bytes)} to move and {Size(free)} free on {Path.GetPathRoot(to)}");
        }

        var copy = to + ".moving"; // gets its real name when it is complete
        if (Directory.Exists(copy))
        {
            Directory.Delete(copy, recursive: true); // of a move that was interrupted
        }

        try
        {
            say($"copying   {files.Count:N0} files ({Size(bytes)}) to {to}");
            Directory.CreateDirectory(copy);
            Protect(copy);
            foreach (var folder in Directory.EnumerateDirectories(from, "*", Everything))
            {
                Directory.CreateDirectory(Path.Combine(copy, Path.GetRelativePath(from, folder)));
            }

            var wrong = 0;
            Parallel.ForEach(files, new ParallelOptions { MaxDegreeOfParallelism = 4 }, file =>
            {
                if (!CopyAndCompare(file, Path.Combine(copy, Path.GetRelativePath(from, file.FullName))))
                {
                    Interlocked.Increment(ref wrong);
                }
            });
            if (wrong > 0)
            {
                throw new IOException($"{wrong} files did not arrive with the same content");
            }

            if (Directory.Exists(to))
            {
                Directory.Delete(to); // empty, checked above
            }

            Directory.Move(copy, to);
        }
        catch (Exception ex) when (Inner(ex) is IOException or UnauthorizedAccessException)
        {
            TryDelete(copy);
            throw new LaunchException($"The data could not be moved: {Inner(ex).Message}\n  Nothing has changed; it is still in {from}");
        }

        say("checked   every file has the same content");
        try
        {
            save(to);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new LaunchException($"The data is copied to {to}, but infra\\.env could not be changed: {ex.Message}\n"
                + $"  Revenant still uses {from}. To use the copy, write {Setting}={to} into infra\\.env yourself.");
        }

        if (keepOld)
        {
            return (files.Count, bytes, from);
        }

        database.Dispose();
        index?.Dispose();
        return (files.Count, bytes, TryDelete(from) ? null : from);
    }

    private static string CheckTarget(string from, string to)
    {
        if (!Path.IsPathFullyQualified(to))
        {
            throw new LaunchException($"Give the full path of the new folder, such as D:\\Revenant, not \"{to}\".");
        }

        to = Path.TrimEndingDirectorySeparator(Path.GetFullPath(to));
        if (Path.GetPathRoot(to) == to)
        {
            throw new LaunchException($"Give a folder on that disk, such as {to}Revenant.");
        }

        if (!Directory.Exists(Path.GetPathRoot(to)))
        {
            throw new LaunchException($"There is no disk {Path.GetPathRoot(to)}");
        }

        if (!File.Exists(Path.Combine(from, "revenant.db")))
        {
            throw new LaunchException($"There is nothing to move: {from} holds no Revenant data.");
        }

        if (IsSameOrInside(from, to) || IsSameOrInside(to, from))
        {
            throw new LaunchException($"The data is in {from}. Choose a folder that is neither that one, nor inside it, nor around it.");
        }

        if (File.Exists(to) || (Directory.Exists(to) && Directory.EnumerateFileSystemEntries(to).Any()))
        {
            throw new LaunchException($"{to} exists already and is not empty. Choose a new folder.");
        }

        return to;
    }

    private static bool IsSameOrInside(string path, string folder) =>
        (path + Path.DirectorySeparatorChar).StartsWith(folder + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private static FileStream OpenAlone(string file)
    {
        try
        {
            return new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
        }
        catch (IOException)
        {
            throw new LaunchException("Revenant is running, or another program has its database open. Close it first, then move the data.");
        }
    }

    private static bool CopyAndCompare(FileInfo file, string target)
    {
        byte[] original;
        using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        using (var source = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, FileOptions.SequentialScan))
        using (var copy = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16))
        {
            var buffer = new byte[1 << 20];
            for (int n; (n = source.Read(buffer)) > 0;)
            {
                sha.AppendData(buffer, 0, n);
                copy.Write(buffer, 0, n);
            }

            original = sha.GetHashAndReset();
            copy.Flush(flushToDisk: true); // the old folder goes once this is done, so it has to be on the disk
        }

        File.SetCreationTimeUtc(target, file.CreationTimeUtc);
        File.SetLastWriteTimeUtc(target, file.LastWriteTimeUtc);
        using var written = File.OpenRead(target);
        return SHA256.HashData(written).AsSpan().SequenceEqual(original);
    }

    private static bool TryDelete(string folder)
    {
        try
        {
            if (Directory.Exists(folder))
            {
                Directory.Delete(folder, recursive: true);
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static Exception Inner(Exception ex) => ex is AggregateException { InnerException: { } inner } ? inner : ex;

    public static string Size(long bytes) =>
        bytes >= 1L << 30 ? $"{bytes / (double)(1L << 30):0.0} GB" : $"{Math.Max(1, bytes >> 20)} MB";
}
