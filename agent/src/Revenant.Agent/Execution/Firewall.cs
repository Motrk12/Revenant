using System.Diagnostics;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;

namespace Revenant.Agent.Execution;

/// <summary>
/// The rules Revenant adds to Windows Firewall: blocking one attacker, or everything except the
/// management server. Windows keeps them across restarts, and so does this class what they were made for:
/// when the server gets another address, or the PC another network, an isolated PC has its rules renewed.
///
/// One more rule opens something: <see cref="ShowIncoming"/> lets the network sensor see what arrives.
/// </summary>
public sealed class Firewall
{
    private readonly Func<string, bool> _netsh;
    private readonly Func<LocalNetwork> _network;
    private readonly string _stateFile;
    private readonly ILogger? _logger;
    private readonly object _gate = new(); // orders and the regular check come from two loops
    private Isolated? _isolated;
    private bool _looked;
    private bool _failing;

    /// <param name="netsh">Runs netsh with these arguments; false when it refused.</param>
    /// <param name="stateFile">Where it is noted that this PC is isolated, in the agent's own folder.</param>
    public Firewall(Func<string, bool> netsh, Func<LocalNetwork> network, string stateFile, ILogger? logger = null) =>
        (_netsh, _network, _stateFile, _logger) = (netsh, network, stateFile, logger);

    /// <summary>
    /// Cut this PC off from everything but the server. The agent must still reach the backend for its
    /// orders and the vault for its backups, wherever they are now. Isolating again replaces the rules.
    /// Undo by hand, as administrator: netsh advfirewall firewall delete rule name=RevenantIsolation.
    /// </summary>
    public ExecutionResult Isolate(IReadOnlyList<string> serverUrls)
    {
        lock (_gate)
        {
            var server = Isolation.ManagementAddresses(serverUrls);
            var ok = Apply(new Isolated { Urls = [.. serverUrls], Server = [.. server.Select(a => a.ToString())] }, server);
            return new ExecutionResult(ok,
                !ok ? "netsh refused the isolation rules (is the agent elevated?)"
                : server.Count > 0 ? $"isolated; still reachable: {string.Join(", ", server)}"
                : "isolated completely: the management address could not be resolved");
        }
    }

    /// <summary>Called all the time. While this PC is isolated, it renews the rules when the server or the
    /// network has changed; otherwise it does nothing.</summary>
    public void KeepIsolationCurrent(IReadOnlyList<string> serverUrls)
    {
        lock (_gate)
        {
            if (!_looked)
            {
                // The firewall is what counts: somebody may have taken the rules out by hand. Rules
                // without a note are from an agent before this one, and are renewed.
                _isolated = AreThere() ? Load() ?? new Isolated() : null;
                _looked = true;
                if (_isolated is not null)
                {
                    _logger?.LogWarning("this PC is isolated: only the management server can be reached");
                }
            }

            if (_isolated is not { } was)
            {
                return;
            }

            // A server known by name cannot be looked up now, so its last addresses count.
            var server = was.Urls.SequenceEqual(serverUrls) ? [] : Isolation.ManagementAddresses(serverUrls);
            if (server.Count == 0)
            {
                server = [.. was.Server.Select(IPAddress.Parse)];
            }

            if (server.Count == 0 || Isolation.Rules(server, _network()).SequenceEqual(was.Rules))
            {
                return;
            }

            // Not while a renewal failed: then the rules are missing because of that, and are wanted.
            if (!_failing && !AreThere())
            {
                _isolated = null;
                Save();
                _logger?.LogInformation("this PC is not isolated any more");
                return;
            }

            if (Apply(new Isolated { Urls = [.. serverUrls], Server = [.. server.Select(a => a.ToString())] }, server))
            {
                _failing = false;
                _logger?.LogInformation("renewed the isolation; still reachable: {Server}", string.Join(", ", server));
            }
            else if (!_failing)
            {
                _failing = true; // tried again every time, said once
                _logger?.LogError("could not renew the isolation rules for the server at {Server}", string.Join(", ", server));
            }
        }
    }

    /// <summary>
    /// Block one address both ways: inbound stops the attack reaching this PC, outbound stops this PC
    /// answering or calling back to it. Blocking it again replaces its rules.
    /// </summary>
    public ExecutionResult Block(string target, IReadOnlyList<string> serverUrls)
    {
        // Only a literal IP address reaches netsh: anything else is refused, never passed through.
        if (!IPAddress.TryParse(target, out var address))
        {
            return new ExecutionResult(false, $"refused: '{target}' is not an IP address");
        }

        address = LocalNetwork.Plain(address);
        var why = Isolation.ManagementAddresses(serverUrls).Contains(address)
            ? "is the management server; blocking it would end this PC's protection"
            : _network().WhyNotBlock(address);
        if (why is not null)
        {
            return new ExecutionResult(false, $"refused: {address} {why}");
        }

        var name = $"\"RevenantBlock {address}\"";
        lock (_gate)
        {
            _netsh($"advfirewall firewall delete rule name={name}");
            var ok = _netsh($"advfirewall firewall add rule name={name} dir=in action=block remoteip={address}")
                & _netsh($"advfirewall firewall add rule name={name} dir=out action=block remoteip={address}");
            return new ExecutionResult(ok, ok ? $"blocked {address} (in and out)" : "netsh refused the block rules (is the agent elevated?)");
        }
    }

    public const string SensorRule = "RevenantSensor";

    /// <summary>
    /// Let <paramref name="program"/> receive. Windows Firewall also decides what a program sees that only
    /// watches packets: without such a rule the sensor got every packet this PC sent and no TCP packet it
    /// received, so a port scan or a flood from another device went unseen.
    ///
    /// The rule is for this one program, which listens on no TCP port. No other program can be reached
    /// through it, and a block rule still wins, so an attacker that is blocked stays blocked.
    /// </summary>
    public bool ShowIncoming(string? program)
    {
        // Started as "dotnet Revenant.Agent.dll", the program is the one every .NET program shares.
        if (string.IsNullOrEmpty(program) || Path.GetFileNameWithoutExtension(program).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        lock (_gate)
        {
            _netsh($"advfirewall firewall delete rule name={SensorRule}"); // also one for a folder it was in before
            return _netsh($"advfirewall firewall add rule name={SensorRule} dir=in action=allow program=\"{program}\"");
        }
    }

    /// <summary>Take that rule out again, when the sensor stops or is turned off.</summary>
    public void HideIncoming(string? program)
    {
        lock (_gate)
        {
            _netsh($"advfirewall firewall delete rule name={SensorRule} program=\"{program}\"");
        }
    }

    private bool AreThere() => _netsh($"advfirewall firewall show rule name={Isolation.RuleName}");

    private bool Apply(Isolated state, IReadOnlyCollection<IPAddress> server)
    {
        var rules = Isolation.Rules(server, _network());
        _netsh($"advfirewall firewall delete rule name={Isolation.RuleName}");
        var ok = true;
        foreach (var rule in rules)
        {
            ok &= _netsh($"advfirewall firewall add rule name={Isolation.RuleName} {rule}");
        }

        // When some of them were refused, the rest still count, and the next check tries again.
        state.Rules = ok ? [.. rules] : [];
        (_isolated, _looked) = (state, true);
        Save();
        return ok;
    }

    private Isolated? Load()
    {
        try
        {
            return File.Exists(_stateFile) ? JsonSerializer.Deserialize<Isolated>(File.ReadAllText(_stateFile)) : null;
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private void Save()
    {
        try
        {
            if (_isolated is null)
            {
                File.Delete(_stateFile);
                return;
            }

            File.WriteAllText(_stateFile + ".tmp", JsonSerializer.Serialize(_isolated));
            File.Move(_stateFile + ".tmp", _stateFile, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger?.LogWarning("could not note the isolation: {Reason}", ex.Message);
        }
    }

    public static bool Netsh(string arguments)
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

    /// <summary>What the rules in the firewall were made for.</summary>
    private sealed class Isolated
    {
        [JsonPropertyName("urls")] public List<string> Urls { get; set; } = [];
        [JsonPropertyName("server")] public List<string> Server { get; set; } = [];
        [JsonPropertyName("rules")] public List<string> Rules { get; set; } = [];
    }
}
