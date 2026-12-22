using System.Globalization;
using System.Text.Json;

namespace Revenant.Agent.Security;

/// <summary>
/// The checks a command must pass after its signature verifies and before it runs. A valid signature
/// proves the management server issued the command; it does not prove the command is meant for this PC, or that
/// it is being delivered for the first time. So, using only the fields inside the signed bytes:
/// <list type="bullet">
/// <item>it must name this agent's own endpoint id;</item>
/// <item>its <c>issued_at</c> must be within <see cref="MaxAge"/> of now, either way (so two
/// machines whose clocks disagree by a few minutes still work, while a command captured long ago
/// does not);</item>
/// <item>its <c>nonce</c> must not have been seen before. Nonces are kept for as long as a command
/// can still pass the time check, and saved to disk so a restart does not forget them.</item>
/// </list>
/// Pure apart from the optional state file, and thread-safe.
/// </summary>
public sealed class CommandGuard
{
    /// <summary>How far <c>issued_at</c> may be from this PC's clock, in either direction.</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(15);

    // A nonce must be remembered for as long as its command could still pass the time check: up to
    // MaxAge after issue, issued up to MaxAge ahead of this clock.
    private static readonly TimeSpan Remember = MaxAge + MaxAge;

    private readonly string? _statePath;
    private readonly Dictionary<string, DateTimeOffset> _seen = new(StringComparer.Ordinal);
    private readonly object _gate = new();

    /// <param name="statePath">Where seen nonces are kept across restarts; null keeps them in memory only.</param>
    public CommandGuard(string? statePath = null)
    {
        _statePath = statePath;
        Load();
    }

    /// <summary>
    /// Null when the command may run (its nonce is then recorded), otherwise why it is refused.
    /// </summary>
    public string? Admit(VerifiedCommand command, int ownEndpointId, DateTimeOffset now)
    {
        if (ownEndpointId <= 0)
        {
            return "refused: this agent does not know its endpoint id yet";
        }

        if (command.EndpointId != ownEndpointId)
        {
            return $"refused: the command is for endpoint {command.EndpointId}, this is endpoint {ownEndpointId}";
        }

        if (!DateTimeOffset.TryParse(command.IssuedAt, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out var issued))
        {
            return "refused: the command has no readable issue time";
        }

        var age = now - issued;
        if (age > MaxAge || age < -MaxAge)
        {
            return $"refused: issued at {issued:u}, outside the {MaxAge.TotalMinutes:0}-minute window "
                + "(an old or replayed command, or the two clocks disagree)";
        }

        if (string.IsNullOrEmpty(command.Nonce))
        {
            return "refused: the command has no nonce";
        }

        lock (_gate)
        {
            Prune(now);
            if (_seen.ContainsKey(command.Nonce))
            {
                return "refused: this command was already delivered once (replayed nonce)";
            }

            _seen[command.Nonce] = now;
            Save();
        }

        return null;
    }

    private void Prune(DateTimeOffset now)
    {
        foreach (var stale in _seen.Where(e => now - e.Value > Remember).Select(e => e.Key).ToList())
        {
            _seen.Remove(stale);
        }
    }

    private void Load()
    {
        if (_statePath is null || !File.Exists(_statePath))
        {
            return;
        }

        try
        {
            var saved = JsonSerializer.Deserialize<Dictionary<string, DateTimeOffset>>(File.ReadAllText(_statePath));
            foreach (var (nonce, at) in saved ?? [])
            {
                _seen[nonce] = at;
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            // A damaged file only means older nonces are forgotten; the time window still applies.
        }
    }

    private void Save()
    {
        if (_statePath is null)
        {
            return;
        }

        try
        {
            var temp = _statePath + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(_seen));
            File.Move(temp, _statePath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Kept in memory regardless; only a restart would forget this one.
        }
    }
}
