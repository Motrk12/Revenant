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
public sealed class BackendClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly ILogger<BackendClient> _logger;

    /// <summary>
    /// The endpoint id the backend assigned this agent, learned from its batch replies (0 until the
    /// first one). Vault versions are filed under it, so recovery can find them.
    /// </summary>
    public int AssignedEndpointId { get; private set; }

    public BackendClient(AgentOptions options, ILogger<BackendClient> logger)
    {
        _logger = logger;
        var handler = new HttpClientHandler
        {
            ClientCertificateOptions = ClientCertificateOption.Manual,
        };
        if (File.Exists(options.ClientCertPath))
        {
            handler.ClientCertificates.Add(
                new X509Certificate2(options.ClientCertPath, options.ClientCertPassword));
        }

        handler.ServerCertificateCustomValidationCallback =
            (_, cert, chain, errors) => ValidateAgainstCa(cert, chain, errors, options.CaCertPath);

        _http = new HttpClient(handler) { BaseAddress = new Uri(options.BackendUrl) };
    }

    private static bool ValidateAgainstCa(
        X509Certificate2? cert,
        X509Chain? chain,
        System.Net.Security.SslPolicyErrors errors,
        string caCertPath)
    {
        if (cert is null || !File.Exists(caCertPath))
        {
            return false;
        }

        using var ca = new X509Certificate2(caCertPath);
        using var customChain = new X509Chain();
        customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        customChain.ChainPolicy.CustomTrustStore.Add(ca);
        customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        return customChain.Build(cert);
    }

    public async Task<bool> SendBatchAsync(EventBatch batch, CancellationToken ct)
    {
        try
        {
            var resp = await _http.PostAsJsonAsync("/api/v1/events", batch, ct);
            if (!resp.IsSuccessStatusCode)
            {
                return false;
            }

            var assigned = ParseAssignedEndpointId(await resp.Content.ReadAsStringAsync(ct));
            if (assigned > 0 && assigned != AssignedEndpointId)
            {
                AssignedEndpointId = assigned;
                _logger.LogInformation("backend assigned this agent endpoint id {Id}", assigned);
            }

            return true;
        }
        catch (HttpRequestException ex)
        {
            _logger.LogWarning(ex, "backend unreachable; batch will be re-spooled");
            return false;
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

    public async Task<IReadOnlyList<AgentCommand>> GetCommandsAsync(CancellationToken ct)
    {
        try
        {
            var list = await _http.GetFromJsonAsync<CommandList>("/api/v1/commands", ct);
            return list?.Commands ?? [];
        }
        catch (HttpRequestException)
        {
            return [];
        }
    }

    public async Task AckAsync(CommandAck ack, CancellationToken ct)
    {
        try
        {
            await _http.PostAsJsonAsync("/api/v1/commands/ack", ack, ct);
        }
        catch (HttpRequestException ex)
        {
            _logger.LogWarning(ex, "failed to ack command {CommandId}", ack.CommandId);
        }
    }

    public void Dispose() => _http.Dispose();

    private sealed class CommandList
    {
        public List<AgentCommand> Commands { get; set; } = new();
    }
}
