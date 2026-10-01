using Revenant.Agent.Security;

namespace Revenant.Agent;

/// <summary>Holds the command verifier, or null when the backend public key is not yet installed.</summary>
public sealed class CommandVerification(SignedCommandVerifier? verifier)
{
    public SignedCommandVerifier? Verifier { get; } = verifier;
}
