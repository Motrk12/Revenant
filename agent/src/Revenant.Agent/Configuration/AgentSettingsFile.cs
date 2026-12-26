using System.Text.Json;
using System.Text.Json.Nodes;

namespace Revenant.Agent.Configuration;

/// <summary>
/// Reads and edits the "Agent" section of appsettings.json in place, keeping every other setting.
/// The service writes a server address it rediscovered; the Revenant Agent window writes the mode
/// and the protected folders the person picks. Nobody has to edit the file by hand.
/// </summary>
public static class AgentSettingsFile
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    public static AgentOptions Read(string path)
    {
        var options = new AgentOptions();
        if (Load(path)?[AgentOptions.Section] is not JsonObject agent)
        {
            return options;
        }

        options.BackendUrl = Text(agent["BackendUrl"]) ?? options.BackendUrl;
        options.VaultUrl = Text(agent["VaultUrl"]) ?? options.VaultUrl;
        options.CaCertPath = Text(agent["CaCertPath"]) ?? options.CaCertPath;
        options.ClientCertPath = Text(agent["ClientCertPath"]) ?? options.ClientCertPath;
        if (agent["SandboxMode"] is JsonValue sandbox && sandbox.TryGetValue<bool>(out var on))
        {
            options.SandboxMode = on;
        }

        if (agent["CaptureNetwork"] is JsonValue capture && capture.TryGetValue<bool>(out var watch))
        {
            options.CaptureNetwork = watch;
        }

        if (agent["ProtectedFolders"] is JsonArray folders)
        {
            options.ProtectedFolders = folders.Select(Text).OfType<string>().ToArray();
        }

        return options;
    }

    private static string? Text(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    public static void SetServer(string path, string backendUrl, string vaultUrl) => Edit(path, agent =>
    {
        agent["BackendUrl"] = backendUrl;
        agent["VaultUrl"] = vaultUrl;
    });

    public static void SetServerDataFolder(string path, string folder) => Edit(path, agent => agent["ServerDataFolder"] = folder);

    public static void SetSandboxMode(string path, bool sandbox) => Edit(path, agent => agent["SandboxMode"] = sandbox);

    public static void SetCaptureNetwork(string path, bool capture) => Edit(path, agent => agent["CaptureNetwork"] = capture);

    public static void SetProtectedFolders(string path, IEnumerable<string> folders) =>
        Edit(path, agent => agent["ProtectedFolders"] = new JsonArray(folders.Select(f => (JsonNode?)JsonValue.Create(f)).ToArray()));

    private static void Edit(string path, Action<JsonObject> change)
    {
        var root = Load(path) ?? new JsonObject();
        if (root[AgentOptions.Section] is not JsonObject agent)
        {
            agent = new JsonObject();
            root[AgentOptions.Section] = agent;
        }

        change(agent);
        // Write beside, then swap, so a crash mid-write cannot leave a half-written settings file.
        var temp = path + ".tmp";
        File.WriteAllText(temp, root.ToJsonString(Indented));
        File.Move(temp, path, overwrite: true);
    }

    private static JsonObject? Load(string path)
    {
        try
        {
            return File.Exists(path) ? JsonNode.Parse(File.ReadAllText(path)) as JsonObject : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
