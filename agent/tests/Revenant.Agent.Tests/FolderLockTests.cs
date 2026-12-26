using System.Security.AccessControl;
using System.Security.Principal;
using Revenant.Agent.Security;
using Xunit;

namespace Revenant.Agent.Tests;

/// <summary>
/// The lock on throwaway folders. Without administrator rights the account the tests run under takes the
/// administrators' place; everything else is as on a real PC. With them, as on GitHub, all of it is.
/// </summary>
public sealed class FolderLockTests : IDisposable
{
    private static readonly SecurityIdentifier Administrators =
        new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)
            ? new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)
            : WindowsIdentity.GetCurrent().User!;
    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);
    private static readonly SecurityIdentifier Everybody = new(WellKnownSidType.WorldSid, null);

    private readonly string _home = Directory.CreateTempSubdirectory("lock-").FullName;
    private readonly string _agent;

    public FolderLockTests()
    {
        _agent = Path.Combine(_home, "agent");
        foreach (var file in new[]
                 {
                     "Revenant.Agent.exe", "Revenant.Agent.dll", "RevenantAgent.exe", "README.txt", "appsettings.json",
                     @"certs\agent.pfx", @"spool\1.json", @"de\words.dll",
                 })
        {
            var path = Path.Combine(_agent, file);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, file);
        }

        Open(_agent, Everybody, FileSystemRights.FullControl); // as bad as it gets
    }

    public void Dispose() => GuardLab.Remove(_home);

    private LockReport Lock() => new FolderLock(_agent, administrators: Administrators).Apply();

    private static void Open(string folder, SecurityIdentifier who, FileSystemRights rights)
    {
        var access = new DirectoryInfo(folder).GetAccessControl();
        access.AddAccessRule(new FileSystemAccessRule(who, rights,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(folder).SetAccessControl(access);
    }

    /// <summary>What everybody except SYSTEM and the administrators may do with a file or folder itself.</summary>
    private static FileSystemRights OthersMay(string path)
    {
        FileSystemSecurity security = Directory.Exists(path) ? new DirectoryInfo(path).GetAccessControl() : new FileInfo(path).GetAccessControl();
        Assert.Contains(security.GetOwner(typeof(SecurityIdentifier)), new IdentityReference[] { Administrators, LocalSystem });
        var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        Assert.Contains(rules, r => r.IdentityReference == LocalSystem && r.FileSystemRights == FileSystemRights.FullControl);
        Assert.Contains(rules, r => r.IdentityReference == Administrators && r.FileSystemRights == FileSystemRights.FullControl);
        return rules.Where(r => r.IdentityReference != LocalSystem && r.IdentityReference != Administrators)
            .Aggregate((FileSystemRights)0, (all, r) => all | r.FileSystemRights);
    }

    private static string Permissions(string folder) =>
        new DirectoryInfo(folder).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access);

    [Fact]
    public void OtherProgramsCanOnlyStartTheWindow()
    {
        var report = Lock();
        Assert.True(report.WasOpen, report.Problem);

        const FileSystemRights reading = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
        foreach (var path in Directory.GetFileSystemEntries(_agent, "*", SearchOption.AllDirectories).Append(_agent))
        {
            var mayRead = path == _agent || Path.GetFileName(path) is "RevenantAgent.exe" or "README.txt";
            Assert.Equal(mayRead ? reading : 0, OthersMay(path));
        }

        // What the agent makes from now on is closed by itself, also a file that takes another's place.
        File.WriteAllText(Path.Combine(_agent, "appsettings.json.tmp"), "new");
        File.Move(Path.Combine(_agent, "appsettings.json.tmp"), Path.Combine(_agent, "appsettings.json"), overwrite: true);
        Directory.CreateDirectory(Path.Combine(_agent, "quarantine"));
        Assert.Equal(0, (int)OthersMay(Path.Combine(_agent, "appsettings.json")));
        Assert.Equal(0, (int)OthersMay(Path.Combine(_agent, "quarantine")));

        Assert.False(Lock().WasOpen); // nothing left to do
    }

    [Fact]
    public void AFileThatWasOpenedAgainIsClosedAtTheNextStart()
    {
        Lock();
        var certs = Path.Combine(_agent, "certs");
        Open(certs, Users, FileSystemRights.Modify);
        var alone = new FileInfo(Path.Combine(_agent, "Revenant.Agent.dll"));
        var access = alone.GetAccessControl();
        access.SetAccessRuleProtection(isProtected: true, preserveInheritance: true); // cut off from the folder
        access.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.Write, AccessControlType.Allow));
        alone.SetAccessControl(access);

        Assert.True(Lock().WasOpen);
        Assert.Equal(0, (int)OthersMay(certs));
        Assert.Equal(0, (int)OthersMay(Path.Combine(certs, "agent.pfx")));
        Assert.Equal(0, (int)OthersMay(alone.FullName));
        Assert.False(Lock().WasOpen);
    }

    [Fact]
    public void AFolderWithSomebodysFilesInItIsLeftAlone()
    {
        File.WriteAllText(Path.Combine(_agent, "holiday.jpg"), "mine");
        var before = Permissions(_agent);
        var report = Lock();
        Assert.False(report.WasOpen);
        Assert.Contains("holiday.jpg", report.Problem);
        Assert.Equal(before, Permissions(_agent));
    }

    [Theory]
    [InlineData(@"C:\", true)]
    [InlineData(@"C:\Program Files", true)]
    [InlineData(@"C:\Users\me", true)]
    [InlineData(@"C:\Users\me\Downloads", true)]
    [InlineData(@"C:\Users\me\OneDrive - Work\Desktop", true)]
    [InlineData(@"C:\Users\me\AppData\Local\Temp", true)]
    [InlineData(@"C:\Users\me\Downloads\revenant-agent", false)]
    [InlineData(@"C:\Program Files\Revenant", false)]
    [InlineData(@"C:\Revenant", false)]
    [InlineData(@"D:\tools\revenant-agent", false)]
    public void PlacesThatBelongToMoreThanTheAgentAreNeverLocked(string folder, bool shared) =>
        Assert.Equal(shared, FolderLock.IsSharedPlace(folder));

    [Fact]
    public void PermissionsAreNotSetThroughALink()
    {
        var elsewhere = Directory.CreateDirectory(Path.Combine(_home, "elsewhere")).FullName;
        var before = Permissions(elsewhere);
        GuardLab.Link(Path.Combine(_agent, "logs"), elsewhere);

        var report = Lock();
        Assert.False(report.WasOpen);
        Assert.Contains(@"agent\logs is a link", report.Problem);
        Assert.Equal(before, Permissions(elsewhere));
    }

    [Fact]
    public void AFileThatWasMovedInDoesNotKeepItsPermissions()
    {
        Lock();
        var outside = Path.Combine(_home, "encryptor.exe");
        File.WriteAllText(outside, "harmless stand-in");
        var file = new FileInfo(outside);
        var access = file.GetAccessControl();
        access.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.FullControl, AccessControlType.Allow));
        file.SetAccessControl(access);

        var inside = Path.Combine(_agent, "certs", "quarantined");
        File.Move(outside, inside);
        FolderLock.TakeIn(inside);
        Assert.Equal(0, (int)OthersMay(inside));
        Assert.False(Lock().WasOpen);
    }

    [Fact]
    public void AnAgentReachedThroughALinkIsReported()
    {
        var link = Path.Combine(_home, "shortcut");
        GuardLab.Link(link, _agent);
        Assert.Contains($"{link} is a link", new FolderLock(link, administrators: Administrators).Apply().Problem);
    }

    [Fact]
    public void AFolderAroundItThatOthersMayRenameIsReported()
    {
        Open(_home, Users, FileSystemRights.Modify);
        var report = Lock();
        Assert.True(report.WasOpen, report.Problem); // locked all the same
        Assert.Contains($"they can rename {_home}", report.Problem);

        // Who may delete what is in a folder may rename what is in it, however well that is locked.
        Open(_home, Users, FileSystemRights.DeleteSubdirectoriesAndFiles);
        Assert.Contains($"they can rename {_agent}", Lock().Problem);
    }

    [Fact]
    public void TheFolderThatExtractingTheZipMadeIsLockedToo()
    {
        var around = Path.Combine(_home, "revenant-agent (1)");
        Directory.CreateDirectory(around);
        var agent = Path.Combine(around, "revenant-agent");
        Directory.Move(_agent, agent);
        Open(around, Users, FileSystemRights.Modify);

        new FolderLock(agent, administrators: Administrators).Apply();
        Assert.Equal(FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize, OthersMay(around));

        // With other things in it, it is not only the agent's.
        Open(around, Users, FileSystemRights.Modify);
        File.WriteAllText(Path.Combine(around, "notes.txt"), "mine");
        Assert.Contains($"they can rename {around}", new FolderLock(agent, administrators: Administrators).Apply().Problem);
        Assert.True(OthersMay(around).HasFlag(FileSystemRights.Modify));
    }

    [Fact]
    public void AFolderThatIsNotThereIsReportedNotThrown() =>
        Assert.NotNull(new FolderLock(Path.Combine(_home, "nowhere"), administrators: Administrators).Apply().Problem);
}
