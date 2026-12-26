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

    public static AgentOptions Read(string path) => Parse(File.Exists(path) ? File.ReadAllText(path) : null);

    /// <summary>The settings in the text of an appsettings.json; what it does not say is as usual.</summary>
    public static AgentOptions Parse(string? json)
    {
        var options = new AgentOptions();
        if (Root(json)?[AgentOptions.Section] is not JsonObject agent)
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

        options.SpoolDirectory = Text(agent["SpoolDirectory"]) ?? options.SpoolDirectory;

        return options;
    }

    private static string? Text(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    public static void SetServer(string path, string backendUrl, string vaultUrl) => Edit(path, agent =>
    {
        agent["BackendUrl"] = backendUrl;
        agent["VaultUrl"] = vaultUrl;
    });

    public static void SetVaultToken(string path, string token) => Edit(path, agent => agent["VaultToken"] = token);

    /// <summary>
    /// The settings of a PC that was connected again: everything stays as the person had it, except how
    /// the server is reached. <paramref name="folder"/> is protected as well from now on.
    /// </summary>
    /// <param name="connection">What the new connection says, by the name of the setting.</param>
    /// <returns>Null when <paramref name="json"/> holds no settings to keep.</returns>
    public static string? Reconnected(string? json, IReadOnlyDictionary<string, string> connection, string folder)
    {
        if (Root(json) is not { } root || root[AgentOptions.Section] is not JsonObject agent)
        {
            return null;
        }

        foreach (var (name, value) in connection)
        {
            agent[name] = value;
        }

        if (agent["ProtectedFolders"] is not JsonArray folders)
        {
            agent["ProtectedFolders"] = folders = [];
        }

        if (!folders.Select(Text).OfType<string>().Any(f => Covers(f, folder)))
        {
            folders.Add(JsonValue.Create(folder));
        }

        return root.ToJsonString(Indented);
    }

    private static bool Covers(string folder, string other)
    {
        static string Ending(string f) => f.EndsWith(Path.DirectorySeparatorChar) ? f : f + Path.DirectorySeparatorChar;
        return folder.Length > 0 && Ending(other).StartsWith(Ending(folder), StringComparison.OrdinalIgnoreCase);
    }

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

    private static JsonObject? Load(string path) => Root(File.Exists(path) ? File.ReadAllText(path) : null);

    private static JsonObject? Root(string? json)
    {
        try
        {
            return json is null ? null : JsonNode.Parse(json) as JsonObject;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
