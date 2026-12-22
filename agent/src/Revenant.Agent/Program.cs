using Revenant.Agent;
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
    return await EnrollCommand.RunAsync(enrollArgs, AppContext.BaseDirectory, Console.Out);
}

// A Windows service starts in C:\Windows\System32; the configured paths (certs\, spool\) are
// relative to the program's own folder.
Directory.SetCurrentDirectory(AppContext.BaseDirectory);

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "RevenantAgent");
builder.Logging.AddProvider(new Revenant.Agent.Logging.FileLoggerProvider(Path.Combine(AppContext.BaseDirectory, "logs")));

builder.Services.Configure<AgentOptions>(builder.Configuration.GetSection(AgentOptions.Section));

builder.Services.AddSingleton(sp =>
    sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<AgentOptions>>().Value);
builder.Services.AddSingleton<BackendClient>();
builder.Services.AddSingleton<VaultClient>();
builder.Services.AddSingleton<CommandExecutor>();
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

builder.Build().Run();
return 0;
