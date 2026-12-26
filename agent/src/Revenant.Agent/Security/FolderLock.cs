using System.IO.Enumeration;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Revenant.Agent.Security;

/// <param name="WasOpen">Other programs could write to the folder, or read its secrets, until now.</param>
/// <param name="Problem">What still lets them, in words for the person at the PC; null when nothing does.</param>
public sealed record LockReport(bool WasOpen, string? Problem);

/// <summary>
/// Keeps other programs out of the agent's own folder. The agent runs as Windows' SYSTEM account, with
/// every right on the PC. If any program of the signed-in user could write to its folder, it could put
/// its own code in there and get those rights, or switch the protection off in the settings; and if it
/// could read there, it had the key this PC reports with. A folder extracted from a zip is open like
/// that, so it is closed when the service is installed and checked every time the service starts.
///
/// Afterwards only SYSTEM and administrators may read or write in it. Everybody may see the file names
/// and start RevenantAgent.exe, which then asks Windows for administrator rights as always.
/// </summary>
public sealed class FolderLock
{
    private const FileSystemRights Reading = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;

    /// <summary>With one of these on a folder, somebody can rename it or give himself the rights to.</summary>
    private const FileSystemRights MayRename =
        FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);
    private static readonly SecurityIdentifier TrustedInstaller =
        new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    private static readonly string[] ForEverybody = ["RevenantAgent.exe", "README.txt"];

    // Beside these, the folder is not the agent's own: somebody extracted the program into a folder with
    // other things in it, and locking that would take them away from their owner.
    private static readonly string[] OurPrograms = ["RevenantAgent.exe", "Revenant.Agent.exe", "createdump.exe"];

    private static readonly string[] SomebodysFiles =
        [".exe", ".msi", ".zip", ".pdf", ".docx", ".xlsx", ".pptx", ".jpg", ".jpeg", ".png", ".mp4", ".mp3", ".lnk", ".url"];

    private static readonly string[] PersonalFolders =
        ["Desktop", "Downloads", "Documents", "Pictures", "Music", "Videos", "AppData", "Local", "Roaming", "Temp"];

    private readonly string _folder;
    private readonly SecurityIdentifier _administrators;

    /// <param name="folder">The folder the agent runs from.</param>
    /// <param name="administrators">Who gets in besides SYSTEM; another account in the tests, which run
    /// without administrator rights.</param>
    public FolderLock(string folder, SecurityIdentifier? administrators = null)
    {
        _folder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
        _administrators = administrators ?? new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
    }

    /// <summary>Close the folder where it is open. Never throws: protection goes on either way, and the
    /// report says what is wrong.</summary>
    public LockReport Apply()
    {
        try
        {
            if (WhyNotLockable(_folder) is { } reason)
            {
                return new LockReport(false, reason);
            }

            // Setting permissions through a link would change them at the place it leads to.
            if (Contents().Find(e => e.IsLink) is { } link)
            {
                return new LockReport(false, LinkInside(link.Path));
            }

            var wasOpen = Set(_folder, isFolder: true, TopFolder());

            // Looked at again: only now can nobody add anything any more.
            string? failed = null;
            foreach (var entry in Contents())
            {
                if (entry.IsLink)
                {
                    return new LockReport(wasOpen, LinkInside(entry.Path));
                }

                try
                {
                    wasOpen |= Set(entry.Path, entry.IsFolder, Below(entry.Path, entry.IsFolder));
                }
                catch (Exception ex) when (IsRefusal(ex))
                {
                    failed ??= NotSet(entry.Path, ex); // the others still count
                }
            }

            if (ExtractionFolder() is { } around)
            {
                Set(around, isFolder: true, TopFolder());
            }

            return new LockReport(wasOpen, failed ?? WhoCanReplaceIt());
        }
        catch (Exception ex) when (IsRefusal(ex))
        {
            return new LockReport(false, NotSet(_folder, ex));
        }
    }

    /// <summary>
    /// Give a file that was moved into the agent's folder the permissions of that folder. Moving keeps the
    /// ones it had, and with them its old owner could go on using it.
    /// </summary>
    public static void TakeIn(string file)
    {
        try
        {
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
            new FileInfo(file).SetAccessControl(security);
            security = new FileSecurity();
            security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            new FileInfo(file).SetAccessControl(security);
        }
        catch (Exception ex) when (IsRefusal(ex))
        {
            // An agent started by hand may not name another owner; the service checks at its next start.
        }
    }

    private static bool IsRefusal(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception;

    private static string LinkInside(string link) =>
        $"Other programs can change the agent: {link} is a link to another place. Delete it and start protection again.";

    private static string NotSet(string path, Exception ex) =>
        $"Other programs may be able to change the agent: the permissions of {path} could not be set ({ex.Message.Trim()}).";

    // ------------------------------------------------------------------ whether it can be done
    private string? WhyNotLockable(string folder)
    {
        const string advice = @"Move it to a folder of its own, for example C:\Revenant.";
        var root = Path.GetPathRoot(folder) ?? "";
        if (root.StartsWith(@"\\", StringComparison.Ordinal) || new DriveInfo(root).DriveType == DriveType.Network)
        {
            return $"Other programs can change the agent, because it is on a network drive ({root}). {advice}";
        }

        var format = new DriveInfo(root).DriveFormat;
        if (format is not ("NTFS" or "ReFS"))
        {
            return $"Other programs can change the agent, because drive {root} is formatted as {format}, which has no permissions. {advice}";
        }

        if (IsSharedPlace(folder))
        {
            return $"Other programs can change the agent, because it is directly in {folder}. {advice}";
        }

        var foreign = Directory.EnumerateFiles(folder).Select(Path.GetFileName).FirstOrDefault(f =>
            SomebodysFiles.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase)
            && !OurPrograms.Contains(f, StringComparer.OrdinalIgnoreCase));
        return foreign is null
            ? null
            : $"Other programs can change the agent, because its folder {folder} holds other files too, such as {foreign}. {advice}";
    }

    /// <summary>A place that belongs to Windows or to a person, not to one program.</summary>
    public static bool IsSharedPlace(string folder)
    {
        var parts = folder.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 1)
        {
            return true; // a whole drive
        }

        if (parts[1].Equals("Users", StringComparison.OrdinalIgnoreCase))
        {
            return parts.Length <= 3
                || PersonalFolders.Contains(parts[^1], StringComparer.OrdinalIgnoreCase)
                || parts[^1].StartsWith("OneDrive", StringComparison.OrdinalIgnoreCase);
        }

        return parts.Length == 2
            && new[] { "Windows", "Program Files", "Program Files (x86)", "ProgramData" }.Contains(parts[1], StringComparer.OrdinalIgnoreCase);
    }

    private sealed record Entry(string Path, bool IsFolder, bool IsLink);

    /// <summary>Everything below the folder. Links are listed, not followed.</summary>
    private List<Entry> Contents() =>
    [
        .. new FileSystemEnumerable<Entry>(
            _folder,
            (ref FileSystemEntry e) => new Entry(e.ToFullPath(), e.IsDirectory, IsLink(ref e)),
            new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = false, AttributesToSkip = 0 })
        {
            ShouldRecursePredicate = (ref FileSystemEntry e) => !IsLink(ref e),
        },
    ];

    private static bool IsLink(ref FileSystemEntry e) =>
        (e.Attributes & FileAttributes.ReparsePoint) != 0
        && (e.IsDirectory ? (FileSystemInfo)new DirectoryInfo(e.ToFullPath()) : new FileInfo(e.ToFullPath())).LinkTarget is not null;

    /// <summary>
    /// Extract all makes a folder of the zip's name around the one in the zip. When there is nothing else
    /// in it, it is locked as well, or somebody could rename it with the agent's folder inside.
    /// </summary>
    private string? ExtractionFolder() =>
        Path.GetDirectoryName(_folder) is { } around
        && !IsSharedPlace(around)
        && Path.GetFileName(around).Contains("revenant", StringComparison.OrdinalIgnoreCase)
        && Directory.EnumerateFileSystemEntries(around).Take(2).Count() == 1
            ? around
            : null;

    // ------------------------------------------------------------------ the permissions
    private sealed record Wanted(bool Inherits, List<FileSystemAccessRule> Rules);

    private Wanted TopFolder()
    {
        const InheritanceFlags below = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        return new Wanted(Inherits: false,
        [
            new FileSystemAccessRule(LocalSystem, FileSystemRights.FullControl, below, PropagationFlags.None, AccessControlType.Allow),
            new FileSystemAccessRule(_administrators, FileSystemRights.FullControl, below, PropagationFlags.None, AccessControlType.Allow),
            // This folder only: what the agent writes into it is closed without anybody having to think of it.
            new FileSystemAccessRule(Users, Reading, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow),
        ]);
    }

    private Wanted Below(string path, bool isFolder) =>
        new(Inherits: true, !isFolder && ForEverybody.Any(f => path.Equals(Path.Combine(_folder, f), StringComparison.OrdinalIgnoreCase))
            ? [new FileSystemAccessRule(Users, Reading, AccessControlType.Allow)]
            : []);

    /// <returns>True when something had to be changed.</returns>
    private bool Set(string path, bool isFolder, Wanted wanted)
    {
        FileSystemSecurity now = isFolder
            ? new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner)
            : new FileInfo(path).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        // The owner of a file can always change its permissions.
        var ownerIsRight = now.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner && (owner == _administrators || owner == LocalSystem);
        if (ownerIsRight && now.AreAccessRulesProtected != wanted.Inherits && Describe(Explicit(now)).SetEquals(Describe(wanted.Rules)))
        {
            return false;
        }

        FileSystemSecurity security = isFolder ? new DirectorySecurity() : new FileSecurity();
        security.SetAccessRuleProtection(isProtected: !wanted.Inherits, preserveInheritance: false);
        if (!ownerIsRight)
        {
            security.SetOwner(_administrators);
        }

        wanted.Rules.ForEach(security.AddAccessRule);
        if (security is DirectorySecurity folder)
        {
            new DirectoryInfo(path).SetAccessControl(folder);
        }
        else
        {
            new FileInfo(path).SetAccessControl((FileSecurity)security);
        }

        return true;
    }

    private static IEnumerable<FileSystemAccessRule> Explicit(FileSystemSecurity security) =>
        security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>();

    private static HashSet<string> Describe(IEnumerable<FileSystemAccessRule> rules) =>
        [.. rules.Select(r => $"{r.AccessControlType} {r.IdentityReference.Value} {r.FileSystemRights} {r.InheritanceFlags} {r.PropagationFlags}")];

    // ------------------------------------------------------------------ the folders around it
    /// <summary>
    /// A closed folder still stands in others. Who may rename one of those can put a folder of the same
    /// name in its place, with another program in it, and Windows starts that one as SYSTEM the next time.
    /// While the agent runs, Windows refuses such a rename; the moment is when the PC has just started.
    /// </summary>
    private string? WhoCanReplaceIt()
    {
        for (var folder = _folder; Path.GetDirectoryName(folder) is { } around; folder = around)
        {
            if (new DirectoryInfo(folder).LinkTarget is not null)
            {
                return $"The agent's folder is closed to other programs, but {folder} is a link, which they may be able to lead elsewhere. "
                    + @"To rule that out, move the agent to C:\Revenant.";
            }

            if (OthersMay(around, FileSystemRights.DeleteSubdirectoriesAndFiles)
                || (folder != _folder && (OthersMay(folder, MayRename) || !OwnerIsTrusted(folder))))
            {
                return $"The agent's folder is closed to other programs, but they can rename {folder} and put another program in its place. "
                    + @"To rule that out, move the agent to C:\Revenant.";
            }
        }

        return null;
    }

    private bool OthersMay(string folder, FileSystemRights rights) =>
        new DirectoryInfo(folder).GetAccessControl(AccessControlSections.Access)
            .GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Any(r => r.AccessControlType == AccessControlType.Allow
                && (r.PropagationFlags & PropagationFlags.InheritOnly) == 0
                && (r.FileSystemRights & rights) != 0
                && !IsTrusted((SecurityIdentifier)r.IdentityReference));

    private bool OwnerIsTrusted(string folder) =>
        new DirectoryInfo(folder).GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner
        && IsTrusted(owner);

    private bool IsTrusted(SecurityIdentifier who) => who == _administrators || who == LocalSystem || who == TrustedInstaller;
}
