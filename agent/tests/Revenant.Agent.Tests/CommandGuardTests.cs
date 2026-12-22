using System.Globalization;
using System.Text.Json;
using Revenant.Agent.Security;
using Xunit;

namespace Revenant.Agent.Tests;

public class CommandGuardTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 18, 0, 0, TimeSpan.Zero);

    // issued_at exactly as revenant_backend.security.signing.build_command_body writes it.
    private static VerifiedCommand Command(int endpoint = 7, string nonce = "a1b2c3", DateTimeOffset? issued = null) =>
        new(endpoint, "terminate", "pid:4821", nonce,
            (issued ?? Now).ToString("yyyy-MM-ddTHH:mm:sszzz", CultureInfo.InvariantCulture), default(JsonElement));

    [Fact]
    public void AFreshCommandForThisPcIsAdmitted()
    {
        Assert.Null(new CommandGuard().Admit(Command(), ownEndpointId: 7, Now));
    }

    [Fact]
    public void ACommandForAnotherEndpointIsRefused()
    {
        var refusal = new CommandGuard().Admit(Command(endpoint: 8), ownEndpointId: 7, Now);
        Assert.Contains("endpoint 8", refusal);
    }

    [Fact]
    public void NothingIsAdmittedBeforeTheEndpointIdIsKnown()
    {
        Assert.NotNull(new CommandGuard().Admit(Command(), ownEndpointId: 0, Now));
    }

    [Fact]
    public void ACommandIssuedTooLongAgoIsRefused()
    {
        var old = Command(issued: Now - CommandGuard.MaxAge - TimeSpan.FromSeconds(1));
        Assert.Contains("window", new CommandGuard().Admit(old, 7, Now));
    }

    [Fact]
    public void ModestClockDifferencesInEitherDirectionAreTolerated()
    {
        var guard = new CommandGuard();
        Assert.Null(guard.Admit(Command(nonce: "behind", issued: Now - TimeSpan.FromMinutes(10)), 7, Now));
        Assert.Null(guard.Admit(Command(nonce: "ahead", issued: Now + TimeSpan.FromMinutes(10)), 7, Now));
        Assert.NotNull(guard.Admit(Command(nonce: "far-ahead", issued: Now + TimeSpan.FromMinutes(20)), 7, Now));
    }

    [Fact]
    public void AReplayedNonceIsRefused()
    {
        var guard = new CommandGuard();
        Assert.Null(guard.Admit(Command(), 7, Now));
        Assert.Contains("replayed", guard.Admit(Command(), 7, Now + TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public void AnUnreadableIssueTimeOrMissingNonceIsRefused()
    {
        var guard = new CommandGuard();
        var noTime = new VerifiedCommand(7, "terminate", "pid:1", "n1", "yesterday", default);
        Assert.NotNull(guard.Admit(noTime, 7, Now));
        Assert.NotNull(guard.Admit(Command(nonce: ""), 7, Now));
    }

    [Fact]
    public void SeenNoncesSurviveARestart()
    {
        var state = Path.Combine(Directory.CreateTempSubdirectory().FullName, "seen-commands.json");
        Assert.Null(new CommandGuard(state).Admit(Command(), 7, Now));

        var afterRestart = new CommandGuard(state);
        Assert.Contains("replayed", afterRestart.Admit(Command(), 7, Now + TimeSpan.FromMinutes(1)));
    }

    [Fact]
    public void ADamagedStateFileOnlyForgetsOldNonces()
    {
        var state = Path.Combine(Directory.CreateTempSubdirectory().FullName, "seen-commands.json");
        File.WriteAllText(state, "{ not json");
        Assert.Null(new CommandGuard(state).Admit(Command(), 7, Now));
    }
}
