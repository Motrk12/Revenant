using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Revenant.Agent.Configuration;
using Revenant.Agent.Security;

namespace Revenant.Agent.Execution;

public sealed record ExecutionResult(bool Success, string Detail);

/// <summary>
/// Executes verified backend commands. The agent holds NO authority of its own — this only ever runs
/// after <see cref="SignedCommandVerifier"/> has accepted the signature. In sandbox mode every action
/// is logged but not performed, so the agent can be exercised safely.
/// </summary>
public sealed class CommandExecutor(AgentOptions options, ILogger<CommandExecutor> logger)
{
    /// <param name="command">A command whose signature, target PC, age and nonce have been checked.</param>
    /// <param name="server">The management server's processes on this PC, which no command may stop
    /// or move aside; <see cref="ManagementServer.None"/> when the server runs elsewhere.</param>
    public ExecutionResult Execute(VerifiedCommand command, ManagementServer? server = null)
    {
        server ??= ManagementServer.None;
        if (options.SandboxMode)
        {
            logger.LogInformation("[sandbox] would {Kind} {Target}", command.Kind, command.Target);
            return new ExecutionResult(true, $"sandbox:{command.Kind}");
        }

        try
        {
            return command.Kind switch
            {
                "terminate" => Terminate(command.Target, command.Args, server),
                "quarantine" => Quarantine(command.Target, server),
                "isolate" => Isolate(),
                "delete" => Delete(command.Target),
                "restore" => Restore(command.Target, command.Args),
                "block_ip" => BlockIp(command.Target),
                _ => new ExecutionResult(false, $"unknown command kind: {command.Kind}"),
            };
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "command {Kind} {Target} failed", command.Kind, command.Target);
            return new ExecutionResult(false, ex.Message);
        }
    }

    private ExecutionResult Terminate(string target, JsonElement args, ManagementServer server)
    {
        var pid = ParsePid(target);
        if (pid is null)
        {
            return new ExecutionResult(false, "no pid in target");
        }

        if (server.Owns(pid.Value))
        {
            return new ExecutionResult(false,
                $"refused: pid {pid} is the management server running on this PC, or started it; stopping it would stop the server");
        }

        using var process = Process.GetProcessById(pid.Value);
        var mismatch = ProcessIdentity.Mismatch(args, process.ProcessName, StartTime(process));
        if (mismatch is not null)
        {
            return new ExecutionResult(false, $"refused: pid {pid} {mismatch}");
        }

        process.Kill(entireProcessTree: true);
        return new ExecutionResult(true, $"terminated pid {pid} ({process.ProcessName})");
    }

    private static DateTimeOffset? StartTime(Process process)
    {
        try
        {
            return new DateTimeOffset(process.StartTime);
        }
        catch (Exception)
        {
            return null; // access denied or already exited: the name check still applies
        }
    }

    private static readonly string[] InstalledSoftware =
    [
        Environment.GetFolderPath(Environment.SpecialFolder.Windows),
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
    ];

    private ExecutionResult Quarantine(string path, ManagementServer server)
    {
        if (ProcessIdentity.IsUnderAny(path, InstalledSoftware))
        {
            return new ExecutionResult(false, $"refused: {path} is installed software (Windows or Program Files), not moved");
        }

        if (ProcessIdentity.IsScriptHost(path))
        {
            return new ExecutionResult(false,
                $"refused: {path} is an interpreter other programs run on; stopping the script is enough, and moving it would break them all");
        }

        if (server.RunsFrom(path))
        {
            return new ExecutionResult(false, $"refused: the management server on this PC runs from {path}");
        }

        var dir = Path.Combine(AppContext.BaseDirectory, "quarantine");
        Directory.CreateDirectory(dir);
        var dest = Path.Combine(dir, $"{Guid.NewGuid():N}_{Path.GetFileName(path)}");
        File.Move(path, dest, overwrite: true);
        return new ExecutionResult(true, $"quarantined to {dest}");
    }

    private ExecutionResult Isolate()
    {
        // Block all traffic, in and out, except to the management server: the agent must still reach
        // the backend for the restore commands and the vault for its backups. Re-isolating replaces
        // the rules rather than stacking copies. Undo: netsh advfirewall firewall delete rule
        // name=RevenantIsolation (needs an elevated prompt, as adding the rules does).
        var keep = Isolation.ManagementAddresses(options.BackendUrl, options.VaultUrl);
        var ranges = Isolation.RemoteRangesExcept(keep);
        Netsh($"advfirewall firewall delete rule name={Isolation.RuleName}");
        var ok = Netsh($"advfirewall firewall add rule name={Isolation.RuleName} dir=out action=block remoteip={ranges}")
            & Netsh($"advfirewall firewall add rule name={Isolation.RuleName} dir=in action=block remoteip={ranges}");
        var detail = keep.Count > 0
            ? $"isolated; still reachable: {string.Join(", ", keep)}"
            : "isolated completely: the management address could not be resolved";
        return new ExecutionResult(ok, ok ? detail : "netsh refused the isolation rules (is the agent elevated?)");
    }

    private static bool Netsh(string arguments)
    {
        var psi = new ProcessStartInfo("netsh", arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
        };
        using var p = Process.Start(psi);
        if (p is null)
        {
            return false;
        }

        p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return p.ExitCode == 0;
    }

    private ExecutionResult Delete(string path)
    {
        File.Delete(path);
        return new ExecutionResult(true, $"deleted {path}");
    }

    private ExecutionResult BlockIp(string target)
    {
        // Only a literal IP address reaches netsh: anything else is refused, never passed through.
        if (!IPAddress.TryParse(target, out var address))
        {
            return new ExecutionResult(false, $"refused: '{target}' is not an IP address");
        }

        // Block traffic both ways: inbound stops the attack reaching this PC, outbound stops this PC
        // answering or calling back to it. Re-blocking the same address replaces its rules.
        var ip = address.ToString();
        var name = $"\"RevenantBlock {ip}\"";
        Netsh($"advfirewall firewall delete rule name={name}");
        var ok = Netsh($"advfirewall firewall add rule name={name} dir=in action=block remoteip={ip}")
            & Netsh($"advfirewall firewall add rule name={name} dir=out action=block remoteip={ip}");
        return new ExecutionResult(ok, ok ? $"blocked {ip} (in and out)" : "netsh refused the block rules (is the agent elevated?)");
    }

    private ExecutionResult Restore(string path, JsonElement args)
    {
        if (args.ValueKind != JsonValueKind.Object ||
            !args.TryGetProperty("content_base64", out var contentProp))
        {
            return new ExecutionResult(false, "restore command missing content");
        }

        var bytes = Convert.FromBase64String(contentProp.GetString() ?? "");
        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        File.WriteAllBytes(path, bytes);
        // Read back from the disk, not from the bytes in memory: the hash is the proof of the repair.
        using var written = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var sha = Convert.ToHexString(SHA256.HashData(written)).ToLowerInvariant();
        return new ExecutionResult(true, sha); // backend compares this to the clean version's hash
    }

    private static int? ParsePid(string target)
    {
        var value = target.StartsWith("pid:", StringComparison.OrdinalIgnoreCase)
            ? target[4..]
            : target;
        return int.TryParse(value, out var pid) ? pid : null;
    }
}
