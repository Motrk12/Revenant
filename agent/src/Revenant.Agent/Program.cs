using Revenant.Agent;
using Revenant.Agent.Backup;
using Revenant.Agent.Communication;
using Revenant.Agent.Enrollment;
using Revenant.Agent.Configuration;
using Revenant.Agent.Execution;
using Revenant.Agent.Monitoring;
using Revenant.Agent.Security;

// First run uses --enroll <code> --server http://<server-ip>:8000 to fetch this machine's own
// certificate instead of copying one on a USB stick, then exits. Normal runs skip this.
var enrollArgs = EnrollArgs.Parse(args);
if (enrollArgs is not null)
{
    return await EnrollCommand.RunAsync(enrollArgs, AppContext.BaseDirectory, InstalledAgent.Exe(), Console.Out);
}

// A Windows service starts in C:\Windows\System32; the configured paths (certs\, spool\) are
// relative to the program's own folder.
Directory.SetCurrentDirectory(AppContext.BaseDirectory);

// Before anything in this folder is read or trusted. Only the service: an agent started by hand, such as
// a developer's, leaves the permissions of its folder alone.
var folder = Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService()
    ? new FolderLock(AppContext.BaseDirectory).Apply()
    : new LockReport(WasOpen: false, Problem: null);

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = InstalledAgent.ServiceName);
builder.Logging.AddProvider(new Revenant.Agent.Logging.FileLoggerProvider(Path.Combine(AppContext.BaseDirectory, "logs")));

builder.Services.Configure<AgentOptions>(builder.Configuration.GetSection(AgentOptions.Section));

builder.Services.AddSingleton(sp =>
    sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<AgentOptions>>().Value);
builder.Services.AddSingleton<VaultKey>();
builder.Services.AddSingleton<BackendClient>();
builder.Services.AddSingleton<VaultClient>();
builder.Services.AddSingleton(sp => new WaitingReports(
    sp.GetRequiredService<AgentOptions>().SpoolDirectory, sp.GetRequiredService<AgentOptions>().SpoolLimitMegabytes * 1_000_000L,
    sp.GetRequiredService<ILogger<WaitingReports>>()));
builder.Services.AddSingleton<CommandExecutor>();
builder.Services.AddSingleton(sp => new Firewall(
    Firewall.Netsh, LocalNetwork.Current, Path.Combine(AppContext.BaseDirectory, "isolated.json"), sp.GetRequiredService<ILogger<Firewall>>()));

// Copies of the protected files: the ones that change, and the ones that were there already.
builder.Services.AddSingleton<IBackupStore>(sp => sp.GetRequiredService<VaultClient>());
builder.Services.AddSingleton<BackupReports>();
builder.Services.AddSingleton<Func<int>>(sp => () => sp.GetRequiredService<BackendClient>().AssignedEndpointId);
builder.Services.AddSingleton(sp => new ProtectedFolders(
    sp.GetRequiredService<AgentOptions>().ProtectedFolders, AppContext.BaseDirectory,
    sp.GetRequiredService<AgentOptions>().ServerDataFolder));
builder.Services.AddSingleton(sp => new FolderHistory(
    Path.Combine(AppContext.BaseDirectory, "protected-folders.json"), sp.GetRequiredService<ProtectedFolders>().Roots,
    sp.GetRequiredService<ILogger<FolderHistory>>()));
builder.Services.AddSingleton<PathGuard>();
builder.Services.AddSingleton(sp => new BackupRecord(
    Path.Combine(AppContext.BaseDirectory, "stored-files.jsonl"), sp.GetRequiredService<ILogger<BackupRecord>>()));
builder.Services.AddSingleton<ChangedFiles>();
builder.Services.AddSingleton<FirstBackup>();

// Restores, and what came of the orders carried out, for one whose answer was lost.
builder.Services.AddSingleton<OwnWrites>();
builder.Services.AddSingleton(sp => new FileRestore(
    sp.GetRequiredService<BackendClient>(), sp.GetRequiredService<OwnWrites>(), Path.Combine(AppContext.BaseDirectory, "restoring"),
    sp.GetRequiredService<PathGuard>()));
builder.Services.AddSingleton(new CommandJournal(Path.Combine(AppContext.BaseDirectory, "done-commands.json")));
builder.Services.AddSingleton<ProcessMonitor>();
builder.Services.AddSingleton<NetworkMonitor>();

// Load the backend's Ed25519 command-signing public key if it has been installed.
builder.Services.AddSingleton(sp =>
{
    var options = sp.GetRequiredService<AgentOptions>();
    var logger = sp.GetRequiredService<ILogger<Program>>();
    if (File.Exists(options.CommandPublicKeyPath))
    {
        return new CommandVerification(SignedCommandVerifier.FromPemFile(options.CommandPublicKeyPath));
    }

    logger.LogWarning("command public key not found at {Path}; commands will be rejected",
        options.CommandPublicKeyPath);
    return new CommandVerification(null);
});

// Freshness and replay checks for commands whose signature verified; the nonces it has seen are kept
// beside the program so a restart does not forget them.
builder.Services.AddSingleton(new CommandGuard(Path.Combine(AppContext.BaseDirectory, "seen-commands.json")));

builder.Services.AddHostedService<Worker>();

var agent = builder.Build();
var log = agent.Services.GetRequiredService<ILogger<FolderLock>>();
if (folder.WasOpen)
{
    log.LogWarning("the agent's folder was open to other programs on this PC; it is closed now");
}

if (folder.Problem is not null)
{
    log.LogWarning("{Problem}", folder.Problem);
}

agent.Run();
return 0;
