using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Revenant.Launcher;

/// <summary>
/// Revenant.exe: run the management server side on this machine and open the console.
///
/// It starts the vault and the backend natively from the project's own Python environment (no
/// Docker needed), keeps the database (SQLite) and the vault's versions in one folder (DataFolder),
/// waits until both answer their health checks, and opens http://localhost:8000. By default the
/// console is open to the network and the agent API listens on 8443; --local-only binds everything to
/// 127.0.0.1. The development identity header is always OFF.
/// </summary>
public static class Program
{
    private static readonly List<Service> Services = [];

    // Fixed by revenant_backend.serve; the agent's BackendUrl dials it.
    private const int AgentApiPort = 8443;

    public static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.Title = "Revenant";
        Options options;
        try
        {
            options = Options.Parse(args);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException)
        {
            Fail(ex.Message);
            Console.WriteLine(Options.Usage);
            return Pause(2);
        }
        if (options.Help)
        {
            Console.WriteLine(Options.Usage);
            return 0;
        }

        Banner();
        try
        {
            return await RunAsync(options);
        }
        catch (LaunchException ex)
        {
            Fail(ex.Message);
            StopAll();
            return Pause(1);
        }
    }

    private static async Task<int> RunAsync(Options o)
    {
        // ---- 1. find the project and check it is set up
        var repo = RepoLocator.Find(o.Repo, [AppContext.BaseDirectory, Environment.CurrentDirectory], RepoLocator.Baked())
            ?? throw new LaunchException(
                "Could not find the project folder. Run Revenant.exe from inside it, or pass --repo \"D:\\Software Project\".");
        Step($"project   {repo}");

        var python = Path.Combine(repo, ".venv", "Scripts", "python.exe");
        if (!File.Exists(python))
        {
            throw new LaunchException("The Python environment is missing. Run once:  .\\tasks.ps1 setup");
        }

        var models = Directory.Exists(Path.Combine(repo, "ml", "artifacts"))
            ? Directory.GetFiles(Path.Combine(repo, "ml", "artifacts"), "model_card.json", SearchOption.AllDirectories).Length
            : 0;
        if (models == 0)
        {
            Warn("no trained models in ml\\artifacts — the console works, but nothing will be detected");
        }
        else
        {
            Step($"models    {models} loaded from ml\\artifacts");
        }

        await EnsureConsoleBuiltAsync(repo);

        var (env, created) = EnvFile.LoadOrCreate(repo);
        if (created)
        {
            Step("secrets   created infra\\.env with new random tokens");
        }
        var agentToken = env.GetValueOrDefault("VAULT_AGENT_TOKEN") ?? "";
        var backendToken = env.GetValueOrDefault("VAULT_BACKEND_TOKEN") ?? "";
        if (agentToken.Length == 0 || backendToken.Length == 0)
        {
            throw new LaunchException("infra\\.env has no vault tokens. Delete it and run Revenant.exe again to regenerate it.");
        }
        // The dashboard always asks for a sign-in: this token for the network admin, or an endpoint
        // account's username and password.
        var operatorToken = EnvFile.EnsureSecret(repo, "OPERATOR_TOKEN", env);

        // ---- 2. already running? then just open it
        var url = $"http://localhost:{o.BackendPort}/";
        if (o.MoveDataTo is not null && !(PortFree(o.BackendPort) && PortFree(o.VaultPort)))
        {
            throw new LaunchException("Revenant is running. Close its window first, then move the data.");
        }
        if (await IsHealthyAsync($"http://127.0.0.1:{o.BackendPort}/health", "backend"))
        {
            // A copy started without --with-agent-api has no 8443 listener, so the agent could
            // never connect; reusing it silently would look like a hung agent.
            if (o.WithAgentApi && !await IsListeningAsync(AgentApiPort))
            {
                Fail("Revenant is already running, but without the agent API (--with-agent-api).");
                Console.WriteLine("  Close the other Revenant window first, then start this one again.");
                return Pause(1);
            }
            Ok($"Revenant is already running at {url}");
            OpenBrowser(o, url);
            return Pause(0);
        }
        foreach (var port in new[] { o.BackendPort, o.VaultPort })
        {
            if (!PortFree(port))
            {
                throw new LaunchException($"Port {port} is already in use by another program. Stop it (or the Docker stack: docker compose -f infra/docker-compose.yml down) and try again.");
            }
        }

        // ---- 3. data folder, database schema
        var data = DataFolder.Choose(o.DataDir, env);
        if (o.MoveDataTo is { } target)
        {
            return MoveData(repo, data, target, o.KeepOld);
        }
        Directory.CreateDirectory(data);
        if (!Directory.EnumerateFileSystemEntries(data).Any())
        {
            Protect(data); // a new one
        }
        var vaultDir = Path.Combine(data, "vault");
        var logs = Path.Combine(data, "logs");
        Directory.CreateDirectory(vaultDir);
        Directory.CreateDirectory(logs);
        var dbUrl = Paths.SqliteUrl(Path.Combine(data, "revenant.db"));
        Step($"data      {data}");

        var common = new Dictionary<string, string>
        {
            ["PYTHONUNBUFFERED"] = "1",
            ["PYTHONIOENCODING"] = "utf-8",
            ["REVENANT_DATABASE_URL"] = dbUrl,
        };
        Step("database  applying migrations");
        var migrate = await RunToEndAsync(python, "-m alembic upgrade head", Path.Combine(repo, "backend"), common);
        if (migrate.ExitCode != 0)
        {
            throw new LaunchException("Database migration failed:\n" + migrate.Output);
        }

        // ---- 4. start the services
        using var job = new JobObject();

        // What the agent pushes to the vault is the protected files' contents, so the vault is only
        // reachable from another machine over TLS, with the management server's certificate (which
        // the agent pins exactly as it pins the agent API). Without certificates it stays on this
        // machine; revenant_vault.serve refuses a network address without them anyway.
        var certs = Path.Combine(repo, "infra", "certs");
        var serverCert = Path.Combine(certs, "backend", "backend.crt");
        var serverKey = Path.Combine(certs, "backend", "backend.key");
        var caCert = Path.Combine(certs, "ca", "ca.crt");
        var haveCerts = File.Exists(serverCert) && File.Exists(serverKey) && File.Exists(caCert);
        var vaultTls = o.WithAgentApi && haveCerts;
        var vaultHost = vaultTls ? "0.0.0.0" : "127.0.0.1";
        var vaultScheme = vaultTls ? "https" : "http";

        var vaultEnv = new Dictionary<string, string>
        {
            ["PYTHONUNBUFFERED"] = "1",
            ["REVENANT_VAULT_DATA_DIR"] = vaultDir,
            ["REVENANT_VAULT_AGENT_TOKEN"] = agentToken,
            ["REVENANT_VAULT_BACKEND_TOKEN"] = backendToken,
        };
        if (vaultTls)
        {
            vaultEnv["REVENANT_VAULT_TLS_CERT"] = serverCert;
            vaultEnv["REVENANT_VAULT_TLS_KEY"] = serverKey;
        }
        var vault = Service.Start("vault", python,
            $"-m revenant_vault.serve --host {vaultHost} --port {o.VaultPort}",
            cwd: data, env: vaultEnv,
            logPath: Path.Combine(logs, "vault.log"), job: job);
        Services.Add(vault);

        var backendEnv = new Dictionary<string, string>(common)
        {
            // The backend checks an HTTPS vault against the project CA (its certificate lists
            // 127.0.0.1); it reaches the vault on this machine either way.
            ["REVENANT_VAULT_URL"] = $"{vaultScheme}://127.0.0.1:{o.VaultPort}",
            ["REVENANT_CA_CERT_PATH"] = caCert,
            ["REVENANT_VAULT_BACKEND_TOKEN"] = backendToken,
            // An agent on this computer leaves this folder out, or it would back up the backups.
            ["REVENANT_DATA_DIR"] = data,
            // Never on: the header lets a caller claim any endpoint identity.
            ["REVENANT_DEV_TRUST_CN_HEADER"] = "false",
            ["REVENANT_OPERATOR_TOKEN"] = operatorToken,
            // The backend hands this write-only token to agents it enrolls; it is the authority, so
            // holding the agent token is fine (the rule is the reverse: the agent never gets the
            // backend token).
            ["REVENANT_VAULT_AGENT_TOKEN"] = agentToken,
        };
        // Offer the agent program for download on the sign-in page, if it has been built.
        var agentZip = Path.Combine(repo, "dist", "agent-download", "revenant-agent.zip");
        if (File.Exists(agentZip))
        {
            backendEnv["REVENANT_AGENT_DOWNLOAD_PATH"] = agentZip;
        }
        // The agent window's "Open console" link uses this when an agent re-finds the server.
        backendEnv["REVENANT_CONSOLE_PORT"] = o.BackendPort.ToString(CultureInfo.InvariantCulture);
        double? respondThreshold;
        try
        {
            respondThreshold = o.EffectiveRespondThreshold(env);
        }
        catch (ArgumentException)
        {
            throw new LaunchException($"RESPOND_THRESHOLD in infra\\.env must be a number above {Options.AlertThreshold} and at most 1, e.g. 0.75");
        }
        if (respondThreshold is { } threshold)
        {
            backendEnv["REVENANT_RESPOND_THRESHOLD"] = threshold.ToString(CultureInfo.InvariantCulture);
            Warn($"respond threshold {threshold:0.00} (default {Options.DefaultRespondThreshold:0.00}): "
                + "detections from this score open an incident and act on the PC");
        }
        var backend = Service.Start("backend", python,
            $"-m uvicorn revenant_backend.main:app --host {(o.Lan ? "0.0.0.0" : "127.0.0.1")} --port {o.BackendPort}",
            cwd: data, env: backendEnv, logPath: Path.Combine(logs, "backend.log"), job: job);
        Services.Add(backend);

        Step("starting  vault and backend (loading the models takes a few seconds)");
        await WaitHealthyAsync(vault, $"{vaultScheme}://127.0.0.1:{o.VaultPort}/health", "vault",
            vaultTls ? HealthClientTrusting(caCert) : null);
        await WaitHealthyAsync(backend, $"http://127.0.0.1:{o.BackendPort}/health", "backend");

        if (o.WithAgentApi)
        {
            if (!haveCerts)
            {
                Warn("--with-agent-api: no certificates in infra\\certs — run gen-certs first (docs/single-laptop-vm-guide.md, B3). Skipping it, and the vault stays on this machine.");
            }
            else
            {
                Services.Add(Service.Start("agent-api", python, "-m revenant_backend.serve",
                    cwd: data, env: backendEnv, logPath: Path.Combine(logs, "agent-api.log"), job: job));
                Step($"agent API https://0.0.0.0:{AgentApiPort} (mutual TLS, client certificate required)");
                Step($"vault     https://0.0.0.0:{o.VaultPort} (TLS; agents may only add versions)");
                Warn("the vault is listening on all interfaces so the agent can reach it — keep the firewall rules scoped to the agent's network");
            }
        }

        // ---- 5. open the console and stay up until closed
        Console.WriteLine();
        Ok($"Revenant is running.   Dashboard: {url}");
        if (o.Lan)
        {
            foreach (var address in LanAddresses())
            {
                Console.WriteLine($"  on your network: http://{address}:{o.BackendPort}/");
            }
            Warn($"the dashboard is open to your network; allow TCP {o.BackendPort} in the firewall for your LAN only");
        }
        if (o.WithAgentApi)
        {
            Console.WriteLine("  protected PCs: open RevenantAgent.exe on the PC; it finds this server by itself,");
            Console.WriteLine("    also after this server's address changes");
        }
        Console.WriteLine($"  sign in as network admin with the operator token: {operatorToken}");
        Console.WriteLine("    (kept in infra\\.env as OPERATOR_TOKEN; endpoint accounts are made under System)");
        Console.WriteLine($"  logs: {logs}");
        Console.WriteLine("  Close this window or press Ctrl+C to stop everything.");
        Console.WriteLine();
        OpenBrowser(o, url);

        var stop = new TaskCompletionSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            stop.TrySetResult();
        };
        var exited = Task.WhenAny(Services.Select(s => s.Exited));
        var which = await Task.WhenAny(stop.Task, exited);
        if (which == exited)
        {
            var dead = Services.First(s => s.Process.HasExited);
            Fail($"{dead.Name} stopped unexpectedly (exit code {dead.Process.ExitCode}). Last lines of its log:");
            Console.WriteLine(dead.Tail());
            StopAll();
            return Pause(1);
        }

        Console.WriteLine("stopping…");
        StopAll();
        return 0;
    }

    private static int MoveData(string repo, string from, string to, bool keepOld)
    {
        Step($"data      {from}");
        var (files, bytes, left) = DataFolder.Move(from, to, keepOld, dir => EnvFile.Save(repo, DataFolder.Setting, dir), Step);
        Ok($"Moved {files:N0} files ({DataFolder.Size(bytes)}). Revenant uses the new folder from the next start on.");
        if (left is not null)
        {
            Warn(keepOld ? $"the old folder is still there: {left}" : $"the old folder could not be deleted completely; delete it yourself: {left}");
        }
        return Pause(0);
    }

    private static void Protect(string folder)
    {
        try
        {
            DataFolder.Protect(folder);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or InvalidOperationException)
        {
            Warn($"other users of this computer may be able to open {folder}: {ex.Message}");
        }
    }

    private static async Task EnsureConsoleBuiltAsync(string repo)
    {
        var dashboard = Path.Combine(repo, "dashboard");
        if (File.Exists(Path.Combine(dashboard, "dist", "index.html")))
        {
            Step("console   dashboard\\dist is built");
            return;
        }
        Step("console   not built yet — building it once (npm run build)");
        var result = await RunToEndAsync("cmd.exe", "/c npm run build", dashboard, new());
        if (result.ExitCode != 0 || !File.Exists(Path.Combine(dashboard, "dist", "index.html")))
        {
            throw new LaunchException("Could not build the console. In the dashboard folder run:  npm ci  then  npm run build\n" + result.Output);
        }
    }

    private static async Task WaitHealthyAsync(Service service, string url, string expected, HttpClient? http = null)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(120);
        while (DateTime.UtcNow < deadline)
        {
            if (service.Process.HasExited)
            {
                throw new LaunchException($"{service.Name} failed to start. Last lines of its log:\n{service.Tail()}");
            }
            if (await IsHealthyAsync(url, expected, http))
            {
                Step($"healthy   {service.Name}");
                return;
            }
            await Task.Delay(500);
        }
        throw new LaunchException($"{service.Name} did not become healthy within 2 minutes. See {service.LogPath}");
    }

    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(2) };

    /// <summary>A client for health checks against a service using the project's own CA.</summary>
    private static HttpClient HealthClientTrusting(string caPath)
    {
        var ca = new X509Certificate2(caPath);
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
            {
                if (cert is null)
                {
                    return false;
                }
                using var chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(ca);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                return chain.Build(cert);
            },
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(2) };
    }

    private static async Task<bool> IsHealthyAsync(string url, string service, HttpClient? http = null)
    {
        try
        {
            var body = await (http ?? Http).GetStringAsync(url);
            return body.Contains($"\"{service}\"", StringComparison.Ordinal);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return false;
        }
    }

    /// <summary>This server's IPv4 addresses on its up, non-loopback interfaces.</summary>
    private static IEnumerable<string> LanAddresses() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up
                && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(a => a.Address)
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a)
                && !a.ToString().StartsWith("169.254.", StringComparison.Ordinal))
            .Select(a => a.ToString())
            .Distinct();

    private static async Task<bool> IsListeningAsync(int port)
    {
        using var client = new TcpClient();
        try
        {
            await client.ConnectAsync(IPAddress.Loopback, port).WaitAsync(TimeSpan.FromSeconds(2));
            return true;
        }
        catch (Exception e) when (e is SocketException or TimeoutException)
        {
            return false;
        }
    }

    private static bool PortFree(int port)
    {
        try
        {
            var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            listener.Stop();
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    private static async Task<(int ExitCode, string Output)> RunToEndAsync(
        string exe, string args, string cwd, Dictionary<string, string> env)
    {
        var psi = new ProcessStartInfo(exe, args)
        {
            WorkingDirectory = cwd,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var (k, v) in env)
        {
            psi.Environment[k] = v;
        }
        using var p = Process.Start(psi) ?? throw new LaunchException($"could not start {exe}");
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        await p.WaitForExitAsync();
        return (p.ExitCode, (await stdout) + (await stderr));
    }

    private static void OpenBrowser(Options o, string url)
    {
        if (!o.OpenBrowser)
        {
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            Warn($"could not open the browser ({ex.Message}); open {url} yourself");
        }
    }

    private static void StopAll()
    {
        foreach (var s in Services.AsEnumerable().Reverse())
        {
            s.Stop();
        }
    }

    // ------------------------------------------------------------------ console output
    private static void Banner()
    {
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine("REVENANT  ·  intrusion detection & self-healing  ·  management server launcher");
        Console.ResetColor();
        Console.WriteLine(new string('─', 68));
    }

    private static void Step(string text) => Console.WriteLine($"  {text}");

    private static void Ok(string text)
    {
        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine($"● {text}");
        Console.ResetColor();
    }

    private static void Warn(string text)
    {
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine($"  ! {text}");
        Console.ResetColor();
    }

    private static void Fail(string text)
    {
        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine($"✗ {text}");
        Console.ResetColor();
    }

    /// <summary>Keep the window open after a double-click so the message can be read.</summary>
    private static int Pause(int code)
    {
        if (!Console.IsInputRedirected)
        {
            Console.WriteLine("Press any key to close.");
            Console.ReadKey(intercept: true);
        }
        return code;
    }
}

internal sealed class LaunchException(string message) : Exception(message);

/// <summary>One child process (vault, backend, agent API) with its own log file.</summary>
internal sealed class Service
{
    private readonly Queue<string> _tail = new();
    private readonly StreamWriter _log;
    private bool _closed;

    public string Name { get; }
    public string LogPath { get; }
    public Process Process { get; }
    public Task Exited { get; }

    private Service(string name, Process process, string logPath, StreamWriter log)
    {
        Name = name;
        Process = process;
        LogPath = logPath;
        _log = log;
        Exited = process.WaitForExitAsync();
    }

    public static Service Start(string name, string exe, string args, string cwd,
        Dictionary<string, string> env, string logPath, JobObject job)
    {
        var psi = new ProcessStartInfo(exe, args)
        {
            WorkingDirectory = cwd,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var (k, v) in env)
        {
            psi.Environment[k] = v;
        }
        var log = new StreamWriter(logPath, append: true, Encoding.UTF8) { AutoFlush = true };
        log.WriteLine($"==== {DateTime.Now:yyyy-MM-dd HH:mm:ss} start {name}");
        var process = Process.Start(psi) ?? throw new LaunchException($"could not start {name}");
        job.Add(process);
        var service = new Service(name, process, logPath, log);
        process.OutputDataReceived += (_, e) => service.OnLine(e.Data);
        process.ErrorDataReceived += (_, e) => service.OnLine(e.Data);
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        return service;
    }

    private void OnLine(string? line)
    {
        if (line is null)
        {
            return;
        }
        lock (_tail)
        {
            if (_closed)
            {
                return;
            }
            _log.WriteLine(line);
            _tail.Enqueue(line);
            while (_tail.Count > 25)
            {
                _tail.Dequeue();
            }
        }
        // Echo only what an operator needs to see: errors and tracebacks.
        if (line.Contains("ERROR", StringComparison.Ordinal) || line.StartsWith("Traceback", StringComparison.Ordinal))
        {
            Console.ForegroundColor = ConsoleColor.DarkYellow;
            Console.WriteLine($"  [{Name}] {line}");
            Console.ResetColor();
        }
    }

    public string Tail()
    {
        lock (_tail)
        {
            return string.Join(Environment.NewLine, _tail.Select(l => "    " + l));
        }
    }

    public void Stop()
    {
        try
        {
            if (!Process.HasExited)
            {
                Process.Kill(entireProcessTree: true);
                Process.WaitForExit(5000);
            }
        }
        catch (InvalidOperationException)
        {
            // already gone
        }
        lock (_tail)
        {
            if (_closed)
            {
                return;
            }
            _closed = true;
            _log.WriteLine($"==== {DateTime.Now:yyyy-MM-dd HH:mm:ss} stop {Name}");
            _log.Dispose();
        }
    }
}
