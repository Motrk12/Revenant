using System.Text.Json;
using System.Text.Json.Serialization;

namespace Revenant.Agent.Configuration;

/// <summary>
/// What the agent service is doing, written to status.json every cycle so the Revenant Agent window
/// can show it: whether the server answers, when the last report landed, and what is waiting.
/// </summary>
public sealed class AgentStatus
{
    public const string FileName = "status.json";

    [JsonPropertyName("updated_utc")] public DateTimeOffset UpdatedUtc { get; set; }
    [JsonPropertyName("connected")] public bool Connected { get; set; }
    [JsonPropertyName("last_contact_utc")] public DateTimeOffset? LastContactUtc { get; set; }
    [JsonPropertyName("last_error")] public string? LastError { get; set; }

    /// <summary>Why the server does not accept this PC any more; null while it does.</summary>
    [JsonPropertyName("refused")] public string? Refused { get; set; }
    [JsonPropertyName("backend_url")] public string BackendUrl { get; set; } = "";
    [JsonPropertyName("console_url")] public string? ConsoleUrl { get; set; }
    [JsonPropertyName("endpoint_id")] public int EndpointId { get; set; }
    [JsonPropertyName("sandbox")] public bool Sandbox { get; set; }
    [JsonPropertyName("protected_folders")] public string[] ProtectedFolders { get; set; } = [];
    [JsonPropertyName("waiting_batches")] public int WaitingBatches { get; set; }
    [JsonPropertyName("note")] public string? Note { get; set; }

    /// <summary>A firewall keeps from the agent what arrives, so attacks over the network go unseen.</summary>
    [JsonPropertyName("incoming_hidden")] public bool IncomingHidden { get; set; }
    [JsonPropertyName("backup")] public BackupStatus? Backup { get; set; }

    public static void Write(string path, AgentStatus status)
    {
        var temp = path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(status));
        File.Move(temp, path, overwrite: true);
    }

    public static AgentStatus? Read(string path)
    {
        try
        {
            return File.Exists(path) ? JsonSerializer.Deserialize<AgentStatus>(File.ReadAllText(path)) : null;
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return null; // mid-swap or locked: the window just tries again on its next tick
        }
    }
}
