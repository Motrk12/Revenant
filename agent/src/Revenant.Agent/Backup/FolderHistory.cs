using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;
using Revenant.Agent.Security;

namespace Revenant.Agent.Backup;

/// <summary>
/// The folders this PC protects or has protected, and where each of them really is. Kept because of two
/// questions the settings alone do not answer:
/// <list type="bullet">
/// <item>may a file be restored whose folder is not protected any more? Its versions are still there;</item>
/// <item>does a protected folder still lead to where it did when somebody chose it? A program could have
/// replaced it with a link to a Windows folder, and wait for the agent to write a file of its there.</item>
/// </list>
/// </summary>
public sealed class FolderHistory
{
    private readonly string _file;
    private readonly ILogger? _logger;
    private readonly object _gate = new();
    private readonly List<Known> _known;

    /// <param name="file">Where it is kept, in the agent's own folder.</param>
    /// <param name="roots">The folders that are protected now (<see cref="ProtectedFolders.Roots"/>).</param>
    public FolderHistory(string file, IEnumerable<string> roots, ILogger? logger = null)
    {
        (_file, _logger) = (file, logger);
        _known = Load(file);
        var now = roots.ToList();
        lock (_gate)
        {
            foreach (var known in _known)
            {
                known.Protected = now.Any(known.IsAbout);
            }

            foreach (var root in now.Where(r => !_known.Any(k => k.IsAbout(r) && k.WasProtected)))
            {
                // New, or taken out and added again: where it leads now is what the person meant.
                _known.RemoveAll(k => k.IsAbout(root));
                _known.Add(new Known { Path = root, Protected = true, Real = Where(root) });
            }

            Save();
        }
    }

    /// <summary>A protected folder that was missing is there now.</summary>
    public void Seen(string root)
    {
        lock (_gate)
        {
            if (_known.Find(k => k.IsAbout(root)) is { Real: null } known && Where(root) is { } real)
            {
                known.Real = real;
                Save();
            }
        }
    }

    /// <summary>The folder <paramref name="path"/> belongs to and where that folder really is, or null when
    /// no folder around it was ever protected here.</summary>
    public (string Root, string Real)? Of(string path)
    {
        lock (_gate)
        {
            return _known.Where(k => ProtectedFolders.IsUnder(path, k.Path)).MaxBy(k => k.Path.Length) is { } known
                ? (known.Path, known.Real ?? known.Path)
                : null;
        }
    }

    private static string? Where(string folder)
    {
        try
        {
            return Directory.Exists(folder) ? RealPath.Of(folder) : null;
        }
        catch (IOException)
        {
            return null; // looked up again when it is seen
        }
    }

    private static List<Known> Load(string file)
    {
        try
        {
            var known = File.Exists(file) ? JsonSerializer.Deserialize<List<Known>>(File.ReadAllText(file)) ?? [] : [];
            known.ForEach(k => k.WasProtected = k.Protected);
            return known;
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    private void Save()
    {
        try
        {
            File.WriteAllText(_file + ".tmp", JsonSerializer.Serialize(_known));
            File.Move(_file + ".tmp", _file, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger?.LogWarning("could not save the list of protected folders: {Reason}", ex.Message);
        }
    }

    private sealed class Known
    {
        [JsonPropertyName("path")] public string Path { get; set; } = "";
        [JsonPropertyName("protected")] public bool Protected { get; set; }
        [JsonPropertyName("real")] public string? Real { get; set; }

        /// <summary>When the agent last ran.</summary>
        [JsonIgnore] public bool WasProtected { get; set; }

        public bool IsAbout(string root) => Path.Equals(root, StringComparison.OrdinalIgnoreCase);
    }
}
