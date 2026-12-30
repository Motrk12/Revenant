using System.Text.Json.Serialization;

namespace Revenant.Agent.Communication;

/// <summary>A feature sample for one model kind (static|network|behaviour).</summary>
public sealed class FeatureSample
{
    [JsonPropertyName("kind")] public string Kind { get; set; } = "";
    [JsonPropertyName("values")] public object Values { get; set; } = Array.Empty<double>();
    [JsonPropertyName("technique_hint")] public string? TechniqueHint { get; set; }

    /// <summary>Network samples: the offending source IP, so the backend can block it. Null when this PC began the
    /// conversation, 127.0.0.1 when it did with itself.</summary>
    [JsonPropertyName("source_ip")] public string? SourceIp { get; set; }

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

/// <summary>
/// A file that was copied because it was there, not because it was seen changing: from before
/// protection began, or changed while the agent was not running. The server tells which.
/// </summary>
public sealed class FoundFileDto
{
    [JsonPropertyName("path")] public string Path { get; set; } = "";
    [JsonPropertyName("sha256")] public string Sha256 { get; set; } = "";
    [JsonPropertyName("size_bytes")] public long SizeBytes { get; set; }
    [JsonPropertyName("high_entropy_ratio")] public double HighEntropyRatio { get; set; }
    [JsonPropertyName("format")] public string Format { get; set; } = "";
    [JsonPropertyName("changed_at")] public DateTimeOffset? ChangedAt { get; set; }
}

public sealed class EventBatch
{
    [JsonPropertyName("hostname")] public string? Hostname { get; set; }
    [JsonPropertyName("os_version")] public string? OsVersion { get; set; }
    [JsonPropertyName("agent_version")] public string? AgentVersion { get; set; }
    [JsonPropertyName("events")] public List<AgentEvent> Events { get; set; } = new();
    [JsonPropertyName("features")] public List<FeatureSample> Features { get; set; } = new();
    [JsonPropertyName("found")] public List<FoundFileDto> Found { get; set; } = new();

    /// <summary>How far the first backup is; null when nothing about it changed.</summary>
    [JsonPropertyName("backup")] public Configuration.BackupStatus? Backup { get; set; }

    /// <summary>
    /// The process that wrote the most since the files began to change. Always sent, also as null:
    /// that tells the server the writer is unknown, so it does not guess one.
    /// </summary>
    [JsonPropertyName("suspect")] public SuspectProcessDto? Suspect { get; set; }

    /// <summary>When this batch was put together; kept in the spool file, so a resent batch keeps it.</summary>
    [JsonPropertyName("captured_at")] public DateTimeOffset? CapturedAt { get; set; }

    /// <summary>
    /// Seconds since <see cref="CapturedAt"/>, set just before sending. The server records a batch
    /// older than its evidence window without acting on it: a replay after an outage names
    /// processes that have long gone.
    /// </summary>
    [JsonPropertyName("age_seconds")] public double? AgeSeconds { get; set; }

    /// <summary>Which key this agent has for the vault (<see cref="VaultKey.Fingerprint"/>), as of the
    /// moment of sending. When it is not the one the server wants used, the answer brings that one.</summary>
    [JsonPropertyName("vault_key")] public string? VaultKey { get; set; }

    public double? AgeAt(DateTimeOffset now) =>
        CapturedAt is { } at ? Math.Max(0, (now - at).TotalSeconds) : null;
}

public sealed class CommandAck
{
    [JsonPropertyName("command_id")] public int CommandId { get; set; }
    [JsonPropertyName("success")] public bool Success { get; set; }
    [JsonPropertyName("result")] public string? Result { get; set; }
}
