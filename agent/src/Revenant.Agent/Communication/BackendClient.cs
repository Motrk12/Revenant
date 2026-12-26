using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Revenant.Agent.Configuration;
using Revenant.Agent.Security;

namespace Revenant.Agent.Communication;

/// <summary>
/// Talks to the backend's agent API over mutual TLS. The agent presents its client certificate and
/// pins the backend to the local CA; without a valid certificate the connection cannot be made.
/// </summary>
public sealed class BackendClient : Execution.IRestoreSource, IDisposable
{
    /// <summary>The CN gen-certs gives the management server's TLS certificate.</summary>
    public const string ServerCommonName = "revenant-backend";

    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    // A server that stopped answering must not stall the agent's cycle for Windows' ~21 s TCP
    // connect timeout on every call; long enough for a large batch on a slow link.
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(15);

    // The server holds a long-poll open for up to 25 s (command_poll_seconds); allow for that plus a
    // slow link before calling the server unreachable.
    private static readonly TimeSpan LongPollTimeout = TimeSpan.FromSeconds(40);

    // For the content of a restore: how long nothing may arrive, not how long all of it may take. The
    // server first re-reads the whole stored file to verify it, which takes a while for a large one.
    private static readonly TimeSpan LongestSilence = TimeSpan.FromMinutes(5);

    // A server that has disconnected this PC does not change its mind by itself: it takes a new code,
    // and that restarts the agent. So it is asked again only now and then.
    private static readonly TimeSpan PauseWhenRefused = TimeSpan.FromMinutes(1);

    // The batch loop and the command loop share this client, so its health fields change from two
    // tasks at once.
    private readonly object _state = new();

    private readonly HttpClientHandler _handler;
    private readonly ILogger<BackendClient> _logger;
    private readonly VaultKey _vaultKey;
    private HttpClient _http;
    private DateTimeOffset _askAgain;

    /// <summary>
    /// The endpoint id the backend assigned this agent, learned from its batch replies (0 until the
    /// first one). Vault versions are filed under it, so recovery can find them.
    /// </summary>
    public int AssignedEndpointId { get; private set; }

    /// <summary>Names the database and the vault this PC's backups are in, once the server has said so.</summary>
    public string? BackupSet { get; private set; }

    /// <summary>The server's own folder, which it names only when it runs on this same PC.</summary>
    public string? ServerData { get; private set; }

    public string BaseUrl => _http.BaseAddress?.ToString().TrimEnd('/') ?? "";

    /// <summary>When the server last answered anything; null until it has.</summary>
    public DateTimeOffset? LastContact { get; private set; }

    /// <summary>Why the last call failed, in words for the Revenant Agent window; null after a success.</summary>
    public string? LastError { get; private set; }

    /// <summary>Why the server does not accept this PC any more, in its own words; null while it does.
    /// Until that changes, reports and command checks fail without being sent, except once a minute.</summary>
    public string? Refused { get; private set; }

    /// <summary>Calls in a row that could not reach the server at all (an HTTP error answer is not counted).</summary>
    public int UnreachableInARow { get; private set; }

    public BackendClient(AgentOptions options, VaultKey vaultKey, ILogger<BackendClient> logger)
    {
        _logger = logger;
        _vaultKey = vaultKey;
        _handler = new HttpClientHandler
        {
            ClientCertificateOptions = ClientCertificateOption.Manual,
        };
        if (File.Exists(options.ClientCertPath))
        {
            _handler.ClientCertificates.Add(
                new X509Certificate2(options.ClientCertPath, options.ClientCertPassword));
        }

        X509Certificate2? ca = File.Exists(options.CaCertPath) ? new X509Certificate2(options.CaCertPath) : null;
        _handler.ServerCertificateCustomValidationCallback =
            (_, cert, _, _) => ca is not null && cert is not null && IsTrustedServer(cert, ca);

        _http = NewClient(options.BackendUrl);
    }

    /// <summary>
    /// The management server is whoever holds a certificate our CA issued <i>for a server</i>: it
    /// must chain to the pinned CA, carry the serverAuth usage and the backend's name. The address
    /// is deliberately not checked, because the management server's address changes; the usage check is what
    /// stops another agent's certificate (same CA, clientAuth only) from posing as the server.
    /// </summary>
    public static bool IsTrustedServer(X509Certificate2 cert, X509Certificate2 ca)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(ca);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid(ServerAuthOid));
        if (!chain.Build(cert))
        {
            return false;
        }

        var forServers = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .Any(eku => eku.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>().Any(o => o.Value == ServerAuthOid));
        return forServers && cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false) == ServerCommonName;
    }

    /// <summary>Dial a different address from now on (the server was found somewhere new).</summary>
    public void Retarget(string backendUrl)
    {
        // The old client is left for the collector rather than disposed: a call may still be using it.
        _http = NewClient(backendUrl);
        UnreachableInARow = 0;
    }

    private HttpClient NewClient(string baseUrl) =>
        new(_handler, disposeHandler: false) { BaseAddress = new Uri(baseUrl), Timeout = Timeout.InfiniteTimeSpan };

    public async Task<bool> SendBatchAsync(EventBatch batch, CancellationToken ct) =>
        await DeliverAsync(batch, ct) == Delivery.Received;

    public async Task<Delivery> DeliverAsync(EventBatch batch, CancellationToken ct)
    {
        if (HoldsBack())
        {
            return Delivery.NotNow;
        }

        batch.AgeSeconds = batch.AgeAt(DateTimeOffset.UtcNow);
        batch.VaultKey = _vaultKey.Fingerprint;
        try
        {
            using var timeout = Deadline(ct);
            using var resp = await _http.PostAsJsonAsync("/api/v1/events", batch, timeout.Token);
            if (!resp.IsSuccessStatusCode)
            {
                await NoteErrorAsync("a report", resp, timeout.Token);
                return resp.StatusCode switch
                {
                    HttpStatusCode.BadRequest or HttpStatusCode.RequestEntityTooLarge
                        or HttpStatusCode.UnprocessableEntity => Delivery.Refused,
                    HttpStatusCode.InternalServerError => Delivery.Failed,
                    _ => Delivery.NotNow,
                };
            }

            Answered(null);
            var reply = await resp.Content.ReadAsStringAsync(ct);
            BackupSet = ParseText(reply, "backup_set") ?? BackupSet;
            ServerData = ParseText(reply, "server_data");
            if (ParseText(reply, "vault_token") is { Length: > 0 } key)
            {
                _vaultKey.Replace(key);
            }

            var assigned = ParseAssignedEndpointId(reply);
            if (assigned > 0 && assigned != AssignedEndpointId)
            {
                AssignedEndpointId = assigned;
                _logger.LogInformation("backend assigned this agent endpoint id {Id}", assigned);
            }

            return Delivery.Received;
        }
        catch (Exception ex) when (Unreachable(ex, ct))
        {
            return Delivery.NotNow;
        }
    }

    /// <summary>The endpoint_id of a batch reply, or 0 when the reply does not carry one.</summary>
    public static int ParseAssignedEndpointId(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("endpoint_id", out var id)
                && id.ValueKind == JsonValueKind.Number
                && id.TryGetInt32(out var value)
                ? value
                : 0;
        }
        catch (JsonException)
        {
            return 0;
        }
    }

    /// <summary>A text field of an answer; null when it does not carry it (yet).</summary>
    public static string? ParseText(string json, string field)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty(field, out var value)
                && value.ValueKind == JsonValueKind.String
                    ? value.GetString()
                    : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// The server's pending commands for this agent, or null when the check failed (unreachable or
    /// refused), so a caller looping on it knows to back off. With <paramref name="wait"/> the server
    /// holds the request open until a command is issued (up to its long-poll limit), so commands are
    /// collected the moment they exist rather than on the next cycle.
    /// </summary>
    /// <param name="working">Orders this agent was given and is still carrying out: without this the
    /// server would take their answers for lost and send them again.</param>
    public async Task<IReadOnlyList<AgentCommand>?> GetCommandsAsync(bool wait, IReadOnlyCollection<int> working, CancellationToken ct)
    {
        if (HoldsBack())
        {
            return null;
        }

        try
        {
            using var timeout = Deadline(ct, wait ? LongPollTimeout : RequestTimeout);
            using var resp = await _http.GetAsync(CommandsRoute(wait, working), timeout.Token);
            if (!resp.IsSuccessStatusCode)
            {
                await NoteErrorAsync("the command check", resp, timeout.Token);
                return null;
            }

            Answered(null);
            var list = await resp.Content.ReadFromJsonAsync<CommandList>(cancellationToken: ct);
            return list?.Commands ?? [];
        }
        catch (Exception ex) when (Unreachable(ex, ct) || ex is JsonException)
        {
            return null;
        }
    }

    public static string CommandsRoute(bool wait, IReadOnlyCollection<int> working) =>
        $"/api/v1/commands?wait={(wait ? "true" : "false")}"
        + (working.Count > 0 ? $"&working={string.Join(',', working)}" : "");

    /// <summary>The content of a restore order, straight to <paramref name="to"/>. The caller checks it
    /// against the hash in the signed order.</summary>
    public async Task<string?> DownloadAsync(int commandId, Stream to, CancellationToken ct)
    {
        try
        {
            using var silence = Deadline(ct, LongestSilence);
            using var response = await _http.GetAsync(
                $"/api/v1/commands/{commandId}/content", HttpCompletionOption.ResponseHeadersRead, silence.Token);
            if (!response.IsSuccessStatusCode)
            {
                return $"the server did not hand out the clean version (answer {(int)response.StatusCode})";
            }

            await using var content = await response.Content.ReadAsStreamAsync(silence.Token);
            var buffer = new byte[64 * 1024];
            int read;
            while ((read = await content.ReadAsync(buffer, silence.Token)) > 0)
            {
                silence.CancelAfter(LongestSilence);
                await to.WriteAsync(buffer.AsMemory(0, read), ct);
            }

            return null;
        }
        catch (Exception ex) when (ex is HttpRequestException or HttpIOException
            || (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return "the connection to the server broke while the clean version was on its way";
        }
    }

    public async Task AckAsync(CommandAck ack, CancellationToken ct)
    {
        try
        {
            using var timeout = Deadline(ct);
            await _http.PostAsJsonAsync("/api/v1/commands/ack", ack, timeout.Token);
        }
        catch (Exception ex) when (Unreachable(ex, ct))
        {
            _logger.LogWarning("could not acknowledge command {CommandId}: {Reason}", ack.CommandId, LastError);
        }
    }

    public void Dispose()
    {
        _http.Dispose();
        _handler.Dispose();
    }

    private static CancellationTokenSource Deadline(CancellationToken ct, TimeSpan? limit = null)
    {
        var source = CancellationTokenSource.CreateLinkedTokenSource(ct);
        source.CancelAfter(limit ?? RequestTimeout);
        return source;
    }

    private bool HoldsBack()
    {
        lock (_state)
        {
            return Refused is not null && DateTimeOffset.UtcNow < _askAgain;
        }
    }

    /// <summary>403 is the answer for this PC, whatever it asks: it was disconnected, or its certificate
    /// has been replaced. The server says which, and the window shows that.</summary>
    private async Task NoteErrorAsync(string what, HttpResponseMessage response, CancellationToken ct)
    {
        if (response.StatusCode != HttpStatusCode.Forbidden)
        {
            Answered($"the server refused {what} ({(int)response.StatusCode} {response.ReasonPhrase})");
            return;
        }

        var why = ParseText(await response.Content.ReadAsStringAsync(ct), "detail")
            ?? "The server does not accept this PC. Connect it again with a new code.";
        Answered($"the server does not accept this PC: {why}", refused: why);
    }

    /// <summary>The server answered (an HTTP error still means it is there).</summary>
    private void Answered(string? error, string? refused = null)
    {
        lock (_state)
        {
            if (UnreachableInARow > 0)
            {
                _logger.LogInformation("reconnected to the server at {Url}", BaseUrl);
            }

            LastContact = DateTimeOffset.UtcNow;
            UnreachableInARow = 0;
            if (error is not null && error != LastError)
            {
                _logger.LogWarning("{Error}", error);
            }

            LastError = error;
            Refused = refused;
            _askAgain = DateTimeOffset.UtcNow + PauseWhenRefused;
        }
    }

    /// <summary>Records a failure to reach the server; false for an exception that is not one (it propagates).</summary>
    private bool Unreachable(Exception ex, CancellationToken ct)
    {
        if (ex is OperationCanceledException && ct.IsCancellationRequested)
        {
            return false; // the agent is stopping, not the server failing
        }

        if (ex is not (HttpRequestException or OperationCanceledException or IOException))
        {
            return false;
        }

        lock (_state)
        {
            LastError = ex is OperationCanceledException
                ? $"the server at {BaseUrl} did not answer in time"
                : $"cannot reach the server at {BaseUrl}: {Innermost(ex).Message}";
            UnreachableInARow++;
            // One line when the server is lost, then one a minute, instead of a stack trace every 5 s.
            if (UnreachableInARow == 1 || UnreachableInARow % 12 == 0)
            {
                _logger.LogWarning("{Error}; reports are kept on disk and sent once it is back", LastError);
            }
        }

        return true;
    }

    private static Exception Innermost(Exception ex)
    {
        while (ex.InnerException is not null)
        {
            ex = ex.InnerException;
        }

        return ex;
    }

    private sealed class CommandList
    {
        public List<AgentCommand> Commands { get; set; } = new();
    }
}
