using System.IO.Enumeration;

namespace Revenant.Agent.Backup;

/// <summary>A file in a protected folder, as the folder lists it: nothing has been read yet.</summary>
/// <param name="CloudOnly">Kept online by OneDrive or a similar program, not on this disk. Reading it
/// would download it, so it is left alone.</param>
public readonly record struct FoundFile(string Path, long Size, DateTime WrittenUtc, DateTime CreatedUtc, bool CloudOnly);

/// <summary>
/// What belongs to the protected folders. A folder inside another one is not looked at twice, links
/// are not followed out of them (or round in circles), and Revenant's own files are left out: the
/// agent writes its status every few seconds, and a server on the same PC stores a copy of every file,
/// so watching either would never end.
/// </summary>
public sealed class ProtectedFolders
{
    private const FileAttributes RecallOnOpen = (FileAttributes)0x0004_0000;
    private const FileAttributes RecallOnDataAccess = (FileAttributes)0x0040_0000;
    private const string UsualServerData = @"\AppData\Local\Revenant\";

    private readonly string _own;
    private volatile string _serverData = "";

    /// <param name="ownFolder">The folder this agent runs from.</param>
    /// <param name="serverData">See <see cref="LeaveOut"/>.</param>
    public ProtectedFolders(IEnumerable<string> configured, string ownFolder, string? serverData = null)
    {
        LeaveOut(serverData);
        _own = Ending(System.IO.Path.GetFullPath(ownFolder));
        var all = configured
            .Where(f => !string.IsNullOrWhiteSpace(f))
            .Select(f => System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(f)))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        Roots = all.Where(f => !all.Any(other => other.Length < f.Length && IsUnder(f, other))).ToList();
    }

    /// <summary>The configured folders, each once and without those inside another.</summary>
    public IReadOnlyList<string> Roots { get; }

    /// <summary>
    /// The folder of a management server on this same PC. Only the server itself says so, over the
    /// authenticated connection: a mark in the folder could be put into any folder by malware, which
    /// would then not be protected any more. A server that names none is another machine: then nothing
    /// is left out any longer.
    /// </summary>
    /// <returns>True when this is news.</returns>
    public bool LeaveOut(string? serverData)
    {
        var folder = !string.IsNullOrWhiteSpace(serverData) && System.IO.Path.IsPathFullyQualified(serverData)
            ? Ending(System.IO.Path.GetFullPath(serverData))
            : "";
        if (folder.Equals(_serverData, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        _serverData = folder;
        return true;
    }

    public bool IsOurOwn(string path) =>
        path.StartsWith(_own, StringComparison.OrdinalIgnoreCase)
        || (_serverData.Length > 0 && path.StartsWith(_serverData, StringComparison.OrdinalIgnoreCase))
        || path.Contains(UsualServerData, StringComparison.OrdinalIgnoreCase);

    public static bool IsUnder(string path, string folder) =>
        path.StartsWith(Ending(folder), StringComparison.OrdinalIgnoreCase);

    /// <summary>Whether reading this file would first download it.</summary>
    public static bool IsCloudOnly(FileAttributes attributes) =>
        (attributes & (RecallOnOpen | RecallOnDataAccess | FileAttributes.Offline)) != 0;

    /// <summary>Every file below one of the roots, hidden ones included. Folders the agent may not open
    /// are passed over.</summary>
    public IEnumerable<FoundFile> Files(string root) =>
        new FileSystemEnumerable<FoundFile>(
            root,
            (ref FileSystemEntry e) => new FoundFile(
                e.ToFullPath(), e.Length, e.LastWriteTimeUtc.UtcDateTime, e.CreationTimeUtc.UtcDateTime,
                IsCloudOnly(e.Attributes)),
            new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 })
        {
            ShouldIncludePredicate = (ref FileSystemEntry e) =>
                !e.IsDirectory && !IsHousekeeping(ref e) && !IsLink(ref e) && !IsOurOwn(e.ToFullPath()),
            ShouldRecursePredicate = (ref FileSystemEntry e) =>
                !IsWindowsOwn(ref e) && !IsLink(ref e) && !IsOurOwn(Ending(e.ToFullPath())),
        };

    // desktop.ini and Thumbs.db, and the note Office leaves beside a document that is open.
    private static bool IsHousekeeping(ref FileSystemEntry e) =>
        (e.Attributes & (FileAttributes.System | FileAttributes.Hidden)) == (FileAttributes.System | FileAttributes.Hidden)
        || e.FileName.StartsWith("~$");

    // When a whole drive is protected.
    private static bool IsWindowsOwn(ref FileSystemEntry e) =>
        e.FileName.Equals("$RECYCLE.BIN", StringComparison.OrdinalIgnoreCase)
        || e.FileName.Equals("System Volume Information", StringComparison.OrdinalIgnoreCase);

    // OneDrive's own folders are marked in the same way as links, but lead nowhere else.
    private static bool IsLink(ref FileSystemEntry e)
    {
        if ((e.Attributes & FileAttributes.ReparsePoint) == 0)
        {
            return false;
        }

        try
        {
            FileSystemInfo entry = e.IsDirectory ? new DirectoryInfo(e.ToFullPath()) : new FileInfo(e.ToFullPath());
            return entry.LinkTarget is not null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true; // cannot tell where it leads
        }
    }

    private static string Ending(string folder) =>
        folder.EndsWith(System.IO.Path.DirectorySeparatorChar) ? folder : folder + System.IO.Path.DirectorySeparatorChar;
}
