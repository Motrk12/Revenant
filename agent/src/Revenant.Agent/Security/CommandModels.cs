using System.Text.Json;
using System.Text.Json.Serialization;

namespace Revenant.Agent.Security;

/// <summary>A command as delivered by the backend (GET /api/v1/commands).</summary>
public sealed class AgentCommand
{
    [JsonPropertyName("id")] public int Id { get; set; }
    [JsonPropertyName("kind")] public string Kind { get; set; } = "";
    [JsonPropertyName("target")] public string Target { get; set; } = "";
    [JsonPropertyName("args")] public JsonElement Args { get; set; }
    [JsonPropertyName("signed_payload")] public string SignedPayload { get; set; } = "";
    [JsonPropertyName("signature")] public string Signature { get; set; } = "";
}

/// <summary>The verified, decoded command body (the exact bytes the backend signed).</summary>
public sealed record VerifiedCommand(
    int EndpointId,
    string Kind,
    string Target,
    string Nonce,
    string IssuedAt,
    JsonElement Args);

public sealed class SignatureVerificationException(string message) : Exception(message);
