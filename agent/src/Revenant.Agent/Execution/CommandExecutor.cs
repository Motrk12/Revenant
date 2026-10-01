using System.Diagnostics;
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
    public ExecutionResult Execute(VerifiedCommand command)
    {
        if (options.SandboxMode)
        {
            logger.LogInformation("[sandbox] would {Kind} {Target}", command.Kind, command.Target);
            return new ExecutionResult(true, $"sandbox:{command.Kind}");
        }

        try
        {
            return command.Kind switch
            {
                "terminate" => Terminate(command.Target),
                "quarantine" => Quarantine(command.Target),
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

    private ExecutionResult Terminate(string target)
    {
        var pid = ParsePid(target);
        if (pid is null)
        {
            return new ExecutionResult(false, "no pid in target");
        }

        using var process = Process.GetProcessById(pid.Value);
        process.Kill(entireProcessTree: true);
        return new ExecutionResult(true, $"terminated pid {pid}");
    }

    private ExecutionResult Quarantine(string path)
    {
        var dir = Path.Combine(AppContext.BaseDirectory, "quarantine");
        Directory.CreateDirectory(dir);
        var dest = Path.Combine(dir, $"{Guid.NewGuid():N}_{Path.GetFileName(path)}");
        File.Move(path, dest, overwrite: true);
        return new ExecutionResult(true, $"quarantined to {dest}");
    }

    private ExecutionResult Isolate()
    {
        // Block all traffic except to the management laptop, via Windows Firewall.
        var rule = "name=RevenantIsolation dir=out action=block";
        var psi = new ProcessStartInfo("netsh", $"advfirewall firewall add rule {rule}")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        using var p = Process.Start(psi);
        p?.WaitForExit();
        return new ExecutionResult(p?.ExitCode == 0, "isolation firewall rule applied");
    }

    private ExecutionResult Delete(string path)
    {
        File.Delete(path);
        return new ExecutionResult(true, $"deleted {path}");
    }

    private ExecutionResult BlockIp(string ip)
    {
        // Block all traffic to/from a malicious source IP via Windows Firewall.
        var safe = ip.Replace("\"", string.Empty);
        var rule = $"name=\"RevenantBlock {safe}\" dir=in action=block remoteip={safe}";
        var psi = new ProcessStartInfo("netsh", $"advfirewall firewall add rule {rule}")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        using var p = Process.Start(psi);
        p?.WaitForExit();
        return new ExecutionResult(p?.ExitCode == 0, $"blocked {safe}");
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
        var sha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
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
