using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Revenant.Agent.Configuration;

namespace Revenant.Agent.Communication;

/// <summary>
/// Pushes pre-change file versions to the vault. WRITE-ONLY by design: this client only ever POSTs new
/// versions and holds the agent's write-only token — it has no method to list, read or delete, so even
/// if the PC is compromised it cannot reach earlier backups.
///
/// The vault on the network speaks TLS with the management server's certificate, checked exactly as
/// <see cref="BackendClient"/> checks the agent API: chained to the pinned CA, issued for a server,
/// named <c>revenant-backend</c>. File contents therefore never cross the network in the clear.
/// </summary>
public sealed class VaultClient : IDisposable
{
    private readonly string _token;
    private readonly ILogger<VaultClient> _logger;
    private readonly HttpClientHandler _handler;
    private HttpClient _http;

    public VaultClient(AgentOptions options, ILogger<VaultClient> logger)
    {
        _logger = logger;
        _token = options.VaultToken;
        X509Certificate2? ca = File.Exists(options.CaCertPath) ? new X509Certificate2(options.CaCertPath) : null;
        _handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback =
                (_, cert, _, _) => ca is not null && cert is not null && BackendClient.IsTrustedServer(cert, ca),
        };
        _http = NewClient(options.VaultUrl);
    }

    /// <summary>Where versions are sent now; changes when the server is found at a new address.</summary>
    public string BaseUrl => _http.BaseAddress!.ToString();

    /// <summary>Push to a different address from now on (the server was found somewhere new).</summary>
    public void Retarget(string vaultUrl) => _http = NewClient(vaultUrl); // old one may still be pushing

    private HttpClient NewClient(string baseUrl) =>
        new(_handler, disposeHandler: false) { BaseAddress = new Uri(Secure(baseUrl)), Timeout = TimeSpan.FromMinutes(10) };

    /// <summary>
    /// The vault's address as it must be dialled. Across the network the vault only speaks TLS, so an
    /// <c>http://</c> address saved by an agent enrolled before that is upgraded to <c>https://</c>.
    /// Plain HTTP stays possible only to this machine itself (a single-machine test setup).
    /// </summary>
    public static string Secure(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttp)
        {
            return url;
        }

        var loopback = uri.IsLoopback || (IPAddress.TryParse(uri.Host, out var ip) && IPAddress.IsLoopback(ip));
        return loopback ? url : new UriBuilder(uri) { Scheme = Uri.UriSchemeHttps }.Uri.ToString().TrimEnd('/');
    }

    /// <summary>The upload route for one version: the metadata in the query, the bytes as the body.</summary>
    public static string StreamRoute(int endpointId, string path, string sha256) =>
        $"/v1/versions/stream?endpoint_id={endpointId}&path={Uri.EscapeDataString(path)}&sha256={sha256}";

    /// <summary>
    /// Stream a file to the vault as a new version, read straight from disk so a large file never
    /// sits in memory. The vault re-hashes what it receives and refuses it unless it matches
    /// <paramref name="sha256"/>, which also catches a file that changed after it was measured.
    /// </summary>
    public async Task<bool> PushVersionAsync(int endpointId, string path, string sha256, CancellationToken ct)
    {
        try
        {
            await using var file = Monitoring.FileMeasure.Open(path, FileOptions.Asynchronous);
            using var request = new HttpRequestMessage(HttpMethod.Post, StreamRoute(endpointId, path, sha256))
            {
                Content = new StreamContent(file, 64 * 1024),
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);

            var resp = await _http.SendAsync(request, ct);
            if (resp.StatusCode == HttpStatusCode.BadRequest)
            {
                _logger.LogDebug("vault refused {Path}: it changed while being uploaded", path);
            }
            else if (!resp.IsSuccessStatusCode)
            {
                _logger.LogWarning("vault push failed for {Path}: {Status}", path, resp.StatusCode);
            }

            return resp.IsSuccessStatusCode;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && !ct.IsCancellationRequested)
        {
            return false; // the file was deleted, renamed or locked before it could be read
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            _logger.LogWarning("vault unreachable while pushing {Path}: {Reason}", path, ex.Message);
            return false;
        }
    }

    public void Dispose()
    {
        _http.Dispose();
        _handler.Dispose();
    }
}
