using System.Diagnostics;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Revenant.Agent.Configuration;
using Revenant.Agent.Security;

namespace Revenant.Agent.Execution;

public sealed record ExecutionResult(bool Success, string Detail);

/// <summary>
/// Executes verified backend commands. The agent holds NO authority of its own — this only ever runs
/// after <see cref="SignedCommandVerifier"/> has accepted the signature. In sandbox mode every action
/// is logged but not performed, so the agent can be exercised safely. A restore, which can take
/// minutes, is carried out by <see cref="FileRestore"/> beside the other orders.
/// </summary>
public sealed class CommandExecutor(AgentOptions options, Firewall firewall, PathGuard paths, ILogger<CommandExecutor> logger)
{
    /// <param name="command">A command whose signature, target PC, age and nonce have been checked.</param>
    /// <param name="server">The management server's processes on this PC, which no command may stop
    /// or move aside; <see cref="ManagementServer.None"/> when the server runs elsewhere.</param>
    /// <param name="serverUrls">Where the agent reaches the server now, which may not be where the
    /// settings said when it started.</param>
    public ExecutionResult Execute(VerifiedCommand command, ManagementServer? server = null, IReadOnlyList<string>? serverUrls = null)
    {
        server ??= ManagementServer.None;
        serverUrls ??= [options.BackendUrl, options.VaultUrl];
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
                "isolate" => firewall.Isolate(serverUrls),
                "delete" => Delete(command.Target),
                "block_ip" => firewall.Block(command.Target, serverUrls),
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

    private static ExecutionResult Quarantine(string target, ManagementServer server)
    {
        if (PathGuard.Plain(target) is not { } path)
        {
            return new ExecutionResult(false, $"refused: {target} is not an ordinary file path");
        }

        // Judged by its name and by where it really is: through a link in the user's own folder, a
        // program of Windows would look like one of his.
        var real = RealPath.Of(path);
        if (new[] { path, real }.Select(p => WhyNotMoved(p, server)).FirstOrDefault(why => why is not null) is { } refused)
        {
            return new ExecutionResult(false, refused);
        }

        var dir = Path.Combine(AppContext.BaseDirectory, "quarantine");
        Directory.CreateDirectory(dir);
        var dest = Path.Combine(dir, $"{Guid.NewGuid():N}_{Path.GetFileName(real)}");
        var from = Path.GetDirectoryName(real)!;
        using var held = RealPath.HoldFolder(from); // so that it is still there when the file is moved
        if (!PathGuard.Same(RealPath.Of(held), from))
        {
            return new ExecutionResult(false, $"refused: {from} was replaced by a link just now");
        }

        File.Move(real, dest, overwrite: true);
        FolderLock.TakeIn(dest);
        return new ExecutionResult(true, $"quarantined to {dest}");
    }

    private static string? WhyNotMoved(string path, ManagementServer server) =>
        ProcessIdentity.IsUnderAny(path, InstalledSoftware) ? $"refused: {path} is installed software (Windows or Program Files), not moved"
        : ProcessIdentity.IsScriptHost(path)
            ? $"refused: {path} is an interpreter other programs run on; stopping the script is enough, and moving it would break them all"
        : server.RunsFrom(path) ? $"refused: the management server on this PC runs from {path}"
        : ProcessIdentity.IsUnderAny(path, [AppContext.BaseDirectory]) ? $"refused: {path} belongs to Revenant itself"
        : null;

    private ExecutionResult Delete(string target)
    {
        using var file = paths.Hold(target, create: false, out var why);
        if (file is null)
        {
            return new ExecutionResult(false, why!);
        }

        if (!File.Exists(file.Path))
        {
            return new ExecutionResult(true, $"{file.Path} is not there any more");
        }

        File.Delete(file.Path);
        return new ExecutionResult(true, $"deleted {file.Path}");
    }

    private static int? ParsePid(string target)
    {
        var value = target.StartsWith("pid:", StringComparison.OrdinalIgnoreCase)
            ? target[4..]
            : target;
        return int.TryParse(value, out var pid) ? pid : null;
    }
}
