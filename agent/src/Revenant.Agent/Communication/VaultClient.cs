using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Revenant.Agent.Configuration;

namespace Revenant.Agent.Communication;

/// <summary>
/// Pushes pre-change file versions to the vault. WRITE-ONLY by design: this client only ever POSTs new
/// versions and holds the agent's write-only token — it has no method to list, read or delete, so even
/// if the PC is compromised it cannot reach earlier backups.
/// </summary>
public sealed class VaultClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly string _token;
    private readonly ILogger<VaultClient> _logger;

    public VaultClient(AgentOptions options, ILogger<VaultClient> logger)
    {
        _logger = logger;
        _token = options.VaultToken;
        _http = new HttpClient { BaseAddress = new Uri(options.VaultUrl) };
    }

    public async Task<bool> PushVersionAsync(int endpointId, string path, byte[] content, CancellationToken ct)
    {
        var sha = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
        var body = new
        {
            endpoint_id = endpointId,
            path,
            sha256 = sha,
            content_base64 = Convert.ToBase64String(content),
        };
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/versions")
        {
            Content = JsonContent.Create(body),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        try
        {
            var resp = await _http.SendAsync(request, ct);
            if (!resp.IsSuccessStatusCode)
            {
                _logger.LogWarning("vault push failed for {Path}: {Status}", path, resp.StatusCode);
            }

            return resp.IsSuccessStatusCode;
        }
        catch (HttpRequestException ex)
        {
            _logger.LogWarning(ex, "vault unreachable while pushing {Path}", path);
            return false;
        }
    }

    public void Dispose() => _http.Dispose();
}
