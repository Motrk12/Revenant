using System.Globalization;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Revenant.Launcher;

/// <summary>Command-line options. Everything has a default, so a double-click needs none.</summary>
public sealed record Options
{
    public string? Repo { get; init; }
    public string? DataDir { get; init; }
    public string? MoveDataTo { get; init; }
    public bool KeepOld { get; init; }
    public int BackendPort { get; init; } = 8000;
    public int VaultPort { get; init; } = 8100;
    public bool OpenBrowser { get; init; } = true;

    // On by default: a double-click should give a server the protected PCs can reach and whose
    // console opens from any browser on the network. --local-only keeps everything on this server.
    public bool WithAgentApi { get; init; } = true;
    public bool Lan { get; init; } = true;
    public double? RespondThreshold { get; init; }
    public bool Help { get; init; }

    /// <summary>The backend's alert threshold; a respond threshold must sit above it.</summary>
    public const double AlertThreshold = 0.5;
    public const double DefaultRespondThreshold = 0.85;

    public static Options Parse(string[] args)
    {
        var o = new Options();
        for (var i = 0; i < args.Length; i++)
        {
            string Next() => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"{args[i]} needs a value");
            o = args[i] switch
            {
                "--repo" => o with { Repo = Next() },
                "--data" => o with { DataDir = Next() },
                "--move-data" => o with { MoveDataTo = Next() },
                "--keep-old" => o with { KeepOld = true },
                "--port" => o with { BackendPort = int.Parse(Next()) },
                "--no-browser" => o with { OpenBrowser = false },
                "--with-agent-api" => o with { WithAgentApi = true },
                "--lan" => o with { Lan = true },
                "--local-only" => o with { Lan = false, WithAgentApi = false },
                "--respond-threshold" => o with { RespondThreshold = ParseThreshold(Next()) },
                "-h" or "--help" or "/?" => o with { Help = true },
                _ => throw new ArgumentException($"unknown option {args[i]}"),
            };
        }
        return o;
    }

    /// <summary>
    /// The threshold from the command line, else RESPOND_THRESHOLD in infra\.env (so a double-click
    /// keeps the value chosen once), else null for the backend's default.
    /// </summary>
    public double? EffectiveRespondThreshold(IReadOnlyDictionary<string, string> env) =>
        RespondThreshold
        ?? (env.TryGetValue("RESPOND_THRESHOLD", out var saved) && saved.Length > 0 ? ParseThreshold(saved) : null);

    private static double ParseThreshold(string value)
    {
        if (!double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var t)
            || t <= AlertThreshold || t > 1.0)
        {
            throw new ArgumentException(
                $"--respond-threshold must be a number above {AlertThreshold} and at most 1, e.g. 0.75");
        }

        return t;
    }

    public const string Usage = """
        Revenant.exe — runs the management server side of Project Revenant on this machine and opens the console.

          Revenant.exe                     start, then open http://localhost:8000. The console is
                                           open to your network (http://<this server's IP>:8000)
                                           and protected PCs connect on 8443 (mutual TLS)
          Revenant.exe --local-only        keep everything on this server: no network access
          Revenant.exe --no-browser        start without opening the browser
          Revenant.exe --respond-threshold 0.75
                                           respond automatically from this score (default 0.85);
                                           lower means fewer missed attacks and more false responses.
                                           RESPOND_THRESHOLD=0.75 in infra\.env sets it for every start
          Revenant.exe --repo <path>       use this project folder
          Revenant.exe --move-data <path>  move the database, the vault and the logs to this new
                                           folder, for example on a larger disk, and use it from
                                           then on (DATA_DIR in infra\.env). Every file is compared
                                           before the old folder is deleted; --keep-old keeps it
          Revenant.exe --data <path>       use this data folder, for this start only
                                           (default: DATA_DIR, else %LOCALAPPDATA%\Revenant)

        Close the window or press Ctrl+C to stop everything.
        """;
}

/// <summary>Finds the project folder: an explicit path, then up from the exe and the current
/// directory, then the path baked in when the exe was published.</summary>
public static class RepoLocator
{
    public static bool IsRepoRoot(string dir) =>
        File.Exists(Path.Combine(dir, "tasks.ps1")) &&
        File.Exists(Path.Combine(dir, "backend", "pyproject.toml")) &&
        Directory.Exists(Path.Combine(dir, "dashboard"));

    public static string? Find(string? explicitPath, IEnumerable<string> startDirs, string? baked)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            return IsRepoRoot(explicitPath) ? Path.GetFullPath(explicitPath) : null;
        }

        foreach (var start in startDirs)
        {
            for (var d = new DirectoryInfo(start); d is not null; d = d.Parent)
            {
                if (IsRepoRoot(d.FullName))
                {
                    return d.FullName;
                }
            }
        }

        return !string.IsNullOrWhiteSpace(baked) && IsRepoRoot(baked) ? baked : null;
    }

    public static string? Baked() =>
        Assembly.GetExecutingAssembly()
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => a.Key == "RepoRoot")?.Value;
}

/// <summary>Reads infra/.env, creating it from .env.example with fresh random secrets the way
/// `tasks.ps1 setup` does, so the launcher and the task runner share the same tokens.</summary>
public static class EnvFile
{
    public static Dictionary<string, string> Parse(IEnumerable<string> lines)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }
            var eq = line.IndexOf('=');
            if (eq > 0)
            {
                values[line[..eq].Trim()] = line[(eq + 1)..].Trim();
            }
        }
        return values;
    }

    /// <summary>Fill every empty <c>KEY=</c> with its own 48-hex-character secret.</summary>
    public static string FillSecrets(string template) =>
        Regex.Replace(template, "(?m)^([A-Z_]+)=\\r?$", m => $"{m.Groups[1].Value}={Secret()}" + (m.Value.EndsWith('\r') ? "\r" : ""));

    public static string Secret() => Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();

    /// <returns>The values, and whether the file had to be created.</returns>
    public static (Dictionary<string, string> Values, bool Created) LoadOrCreate(string repo)
    {
        var envPath = Path.Combine(repo, "infra", ".env");
        var created = false;
        if (!File.Exists(envPath))
        {
            var template = File.ReadAllText(Path.Combine(repo, "infra", ".env.example"));
            File.WriteAllText(envPath, FillSecrets(template), new UTF8Encoding(false));
            created = true;
        }
        return (Parse(File.ReadAllLines(envPath)), created);
    }

    /// <summary>
    /// The value of <paramref name="key"/>, adding a fresh secret first when infra\.env has none, so
    /// a file made before the key existed picks it up.
    /// </summary>
    public static string EnsureSecret(string repo, string key, Dictionary<string, string> values)
    {
        if (values.TryGetValue(key, out var existing) && existing.Length > 0)
        {
            return existing;
        }

        var envPath = Path.Combine(repo, "infra", ".env");
        var secret = Secret();
        File.WriteAllText(envPath, WithSecret(File.ReadAllText(envPath), key, secret), new UTF8Encoding(false));
        values[key] = secret;
        return secret;
    }

    /// <summary>Remember a setting in infra\.env. The file also holds every secret, so the new one is
    /// complete before it takes the place of the old one.</summary>
    public static void Save(string repo, string key, string value)
    {
        var envPath = Path.Combine(repo, "infra", ".env");
        var temp = envPath + ".new";
        File.WriteAllText(temp, With(File.ReadAllText(envPath), key, value), new UTF8Encoding(false));
        File.Move(temp, envPath, overwrite: true);
    }

    /// <summary>Set the <c>KEY=</c> line to <paramref name="value"/>, or append it.</summary>
    public static string With(string text, string key, string value)
    {
        var line = new Regex($"(?m)^{Regex.Escape(key)}=[^\\r\\n]*");
        return line.IsMatch(text) ? line.Replace(text, _ => $"{key}={value}", 1) : WithSecret(text, key, value);
    }

    /// <summary>Set an empty <c>KEY=</c> line to <paramref name="secret"/>, or append the line.</summary>
    public static string WithSecret(string text, string key, string secret)
    {
        var line = new Regex($"(?m)^{Regex.Escape(key)}=(\\r?)$");
        if (line.IsMatch(text))
        {
            return line.Replace(text, $"{key}={secret}$1", 1);
        }

        var newline = text.Contains("\r\n") ? "\r\n" : "\n";
        var body = text.Length == 0 || text.EndsWith('\n') ? text : text + newline;
        return body + $"{key}={secret}{newline}";
    }
}

public static class Paths
{
    /// <summary>A SQLAlchemy SQLite URL for a Windows path (forward slashes, three after the colon).</summary>
    public static string SqliteUrl(string file) => "sqlite:///" + Path.GetFullPath(file).Replace('\\', '/');

    public static string DefaultDataDir() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Revenant");
}
