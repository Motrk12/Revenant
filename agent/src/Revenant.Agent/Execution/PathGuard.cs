using Microsoft.Win32.SafeHandles;
using Revenant.Agent.Backup;
using Revenant.Agent.Security;

namespace Revenant.Agent.Execution;

/// <summary>
/// Which files an order may change. The server's signature says who gave the order, not that its path is
/// harmless: the path was reported by this PC, so an attacker on it had a say in it. And the agent writes
/// with SYSTEM's rights, so a program without rights could make it write for it: put a file into a protected
/// folder, let it be backed up, swap the folder for a link into Windows, and wait for the restore.
///
/// So files are written and deleted only in folders that are, or were, protected here, never in Revenant's
/// own, and only when every folder on the way is really there and not a link to another place.
/// </summary>
public sealed class PathGuard(ProtectedFolders folders, FolderHistory history)
{
    /// <summary>An ordinary full path, tidied up; null for a relative one, a device (<c>\\.\</c>,
    /// <c>NUL</c>), or a hidden stream inside a file (<c>a.txt:b</c>).</summary>
    public static string? Plain(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.Contains('\0'))
        {
            return null;
        }

        var full = Path.GetFullPath(path);
        var root = Path.GetPathRoot(full) ?? "";
        return IsDevice(path) || IsDevice(full) || full[root.Length..].Contains(':') ? null : full;
    }

    private static bool IsDevice(string path) =>
        path.StartsWith(@"\\?", StringComparison.Ordinal) || path.StartsWith(@"\\.", StringComparison.Ordinal)
        || path.StartsWith("//?", StringComparison.Ordinal) || path.StartsWith("//.", StringComparison.Ordinal)
        || path.StartsWith(@"\??\", StringComparison.Ordinal);

    /// <summary>Why an order may not change this file, or null when it may.</summary>
    public string? WhyNot(string path)
    {
        using var held = Hold(path, create: false, out var why);
        return why;
    }

    /// <summary>
    /// Check a path and keep its folder where it is until the result is disposed, so that it cannot be
    /// swapped after the check.
    /// </summary>
    /// <param name="create">Make the folders that are missing; otherwise a file in a missing folder is
    /// simply not there.</param>
    public HeldFile? Hold(string path, bool create, out string? why)
    {
        why = null;
        if (Plain(path) is not { } full)
        {
            why = $"refused: {path} is not an ordinary file path";
            return null;
        }

        if (folders.IsOurOwn(full))
        {
            why = $"refused: {full} belongs to Revenant itself";
            return null;
        }

        if (history.Of(full) is not { } place)
        {
            why = $"refused: {full} is not in a folder that is protected on this PC";
            return null;
        }

        var folder = Path.GetDirectoryName(full)!;
        var there = folder;
        while (!Directory.Exists(there))
        {
            if (Path.GetDirectoryName(there) is not { } above)
            {
                why = $"drive {there} is not there";
                return null;
            }

            there = above;
        }

        // Where a folder on the way really is, when no link leads elsewhere. Above the protected folder
        // only its own path is known, and a protected folder that was a link cannot be made anew.
        string? Expected(string f) =>
            f.Equals(place.Root, StringComparison.OrdinalIgnoreCase) || ProtectedFolders.IsUnder(f, place.Root)
                ? Path.TrimEndingDirectorySeparator(Path.Join(place.Real, Path.GetRelativePath(place.Root, f) is var rest && rest != "." ? rest : ""))
                : place.Real.Equals(place.Root, StringComparison.OrdinalIgnoreCase) ? f : null;

        var at = RealPath.Of(there);
        if (Expected(there) is not { } expected || !Same(at, expected))
        {
            why = $"refused: {there} leads to another place than when it was protected";
            return null;
        }

        // Also under a short name (REVENA~1), or when the protected folder is a link to Revenant's.
        if (folders.IsOurOwn(Path.Join(at, Path.GetRelativePath(there, full))))
        {
            why = $"refused: {full} belongs to Revenant itself";
            return null;
        }

        if (there != folder)
        {
            if (!create)
            {
                return new HeldFile(full, null, "");
            }

            Directory.CreateDirectory(folder);
        }

        var handle = RealPath.HoldFolder(folder);
        var real = Expected(folder)!;
        if (!Same(RealPath.Of(handle), real))
        {
            handle.Dispose();
            why = $"refused: {folder} leads to another place than when it was protected";
            return null;
        }

        if (IsLink(full))
        {
            handle.Dispose();
            why = $"refused: {full} is a link to another file";
            return null;
        }

        return new HeldFile(full, handle, Path.Join(real, Path.GetFileName(full)));
    }

    public static bool Same(string real, string expected) =>
        Path.TrimEndingDirectorySeparator(real).Equals(
            Path.TrimEndingDirectorySeparator(RealPath.WithLongNames(expected)), StringComparison.OrdinalIgnoreCase);

    private static bool IsLink(string path)
    {
        var file = new FileInfo(path);
        return file.Exists && (file.Attributes & FileAttributes.ReparsePoint) != 0 && file.LinkTarget is not null;
    }
}

/// <summary>A file an order may change, in a folder that stays where it is meanwhile.</summary>
public sealed class HeldFile(string path, SafeFileHandle? folder, string real) : IDisposable
{
    public string Path { get; } = path;

    /// <summary>Whether what was opened under <see cref="Path"/> is that file and not one a link led to.</summary>
    public bool Is(SafeFileHandle file) => PathGuard.Same(RealPath.Of(file), real);

    public void Dispose() => folder?.Dispose();
}
