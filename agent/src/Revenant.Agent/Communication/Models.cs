using System.Text.Json.Serialization;

namespace Revenant.Agent.Communication;

/// <summary>A feature sample for one model kind (static|network|behaviour).</summary>
public sealed class FeatureSample
{
    [JsonPropertyName("kind")] public string Kind { get; set; } = "";
    [JsonPropertyName("values")] public object Values { get; set; } = Array.Empty<double>();
    [JsonPropertyName("technique_hint")] public string? TechniqueHint { get; set; }

    /// <summary>Behaviour samples: the process that wrote the most during the sample's window.</summary>
    [JsonPropertyName("suspect")] public SuspectProcessDto? Suspect { get; set; }
}

public sealed class SuspectProcessDto
{
    [JsonPropertyName("pid")] public int Pid { get; set; }
    [JsonPropertyName("image")] public string Image { get; set; } = "";
    [JsonPropertyName("path")] public string? Path { get; set; }
    [JsonPropertyName("started_at")] public DateTimeOffset? StartedAt { get; set; }
    [JsonPropertyName("write_bytes")] public ulong WriteBytes { get; set; }
}

public sealed class AgentEvent
{
    [JsonPropertyName("type")] public string Type { get; set; } = "";
    [JsonPropertyName("ts")] public DateTimeOffset? Ts { get; set; }
    [JsonPropertyName("payload")] public Dictionary<string, object?> Payload { get; set; } = new();
}

public sealed class EventBatch
{
    [JsonPropertyName("hostname")] public string? Hostname { get; set; }
    [JsonPropertyName("os_version")] public string? OsVersion { get; set; }
    [JsonPropertyName("agent_version")] public string? AgentVersion { get; set; }
    [JsonPropertyName("events")] public List<AgentEvent> Events { get; set; } = new();
    [JsonPropertyName("features")] public List<FeatureSample> Features { get; set; } = new();
}

public sealed class CommandAck
{
    [JsonPropertyName("command_id")] public int CommandId { get; set; }
    [JsonPropertyName("success")] public bool Success { get; set; }
    [JsonPropertyName("result")] public string? Result { get; set; }
}
