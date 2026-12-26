using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using Revenant.Agent.Backup;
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
public sealed class VaultClient : IBackupStore, IDisposable
{
    // The limit is on silence, not on the whole upload: a large file over a slow network takes as
    // long as it takes.
    private static readonly TimeSpan LongestSilence = TimeSpan.FromMinutes(5);

    // Ask first before sending more than this, so that a vault with no room says so before the
    // bytes are on their way.
    private const long AskFirst = 64 * 1024;

    private readonly VaultKey _key;
    private readonly HttpClientHandler _handler;
    private HttpClient _http;

    public VaultClient(AgentOptions options, VaultKey key)
    {
        _key = key;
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
        new(_handler, disposeHandler: false) { BaseAddress = new Uri(Secure(baseUrl)), Timeout = Timeout.InfiniteTimeSpan };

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
    public static string StreamRoute(int endpointId, string path, string sha256, bool canWait = false) =>
        $"/v1/versions/stream?endpoint_id={endpointId}&path={Uri.EscapeDataString(path)}&sha256={sha256}"
        + (canWait ? "&can_wait=true" : "");

    /// <summary>
    /// Stream a file to the vault as a new version, read straight from disk so a large file never
    /// sits in memory. The vault re-hashes what it receives and refuses it unless it matches
    /// <paramref name="sha256"/>, which also catches a file that changed after it was measured.
    /// </summary>
    public async Task<PushResult> PushAsync(int endpointId, string path, string sha256, bool canWait, CancellationToken ct)
    {
        FileStream file;
        try
        {
            file = Monitoring.FileMeasure.Open(path, FileOptions.Asynchronous);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return new PushResult(PushOutcome.Gone);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new PushResult(PushOutcome.Unreadable, ex.Message);
        }

        await using (file)
        {
            using var silence = CancellationTokenSource.CreateLinkedTokenSource(ct);
            silence.CancelAfter(LongestSilence);
            var reading = new WatchedFile(file, onRead: () => silence.CancelAfter(LongestSilence));
            using var request = new HttpRequestMessage(HttpMethod.Post, StreamRoute(endpointId, path, sha256, canWait))
            {
                Content = new StreamContent(reading, 64 * 1024),
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _key.Current);
            request.Headers.ExpectContinue = reading.Length > AskFirst;
            try
            {
                using var response = await _http.SendAsync(request, silence.Token);
                return Judge(response.StatusCode);
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException && !ct.IsCancellationRequested)
            {
                if (reading.Failure is { } failure)
                {
                    return new PushResult(PushOutcome.Unreadable, failure);
                }

                return reading.LengthChanged()
                    ? new PushResult(PushOutcome.Changed)
                    : new PushResult(PushOutcome.Unreachable, ex is OperationCanceledException ? "it stopped answering" : ex.Message);
            }
        }
    }

    public async Task<bool> AnswersAsync(CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            using var response = await _http.GetAsync("/health", limit.Token);
            return response.IsSuccessStatusCode;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException && !ct.IsCancellationRequested)
        {
            return false;
        }
    }

    /// <summary>What an answer of the vault means for the file that was sent.</summary>
    public static PushResult Judge(HttpStatusCode status) => status switch
    {
        >= HttpStatusCode.OK and < HttpStatusCode.MultipleChoices => new PushResult(PushOutcome.Stored),
        HttpStatusCode.BadRequest => new PushResult(PushOutcome.Changed), // not the bytes that were measured
        HttpStatusCode.InsufficientStorage => new PushResult(PushOutcome.NoRoom, "answer 507"),
        HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => new PushResult(PushOutcome.Refused, $"answer {(int)status}"),
        HttpStatusCode.TooManyRequests or HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable
            or HttpStatusCode.GatewayTimeout => new PushResult(PushOutcome.Unreachable, $"answer {(int)status}"),
        _ => new PushResult(PushOutcome.Rejected, $"answer {(int)status}"),
    };

    /// <summary>The file being sent. Tells every time some of it was read, and keeps a problem with the
    /// file apart from one with the network, which HttpClient reports in the same way.</summary>
    private sealed class WatchedFile(FileStream file, Action onRead) : Stream
    {
        private readonly long _length = file.Length;

        public string? Failure { get; private set; }

        public bool LengthChanged()
        {
            try
            {
                return file.Length != _length;
            }
            catch (IOException)
            {
                return true;
            }
        }

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => _length;
        public override long Position { get => file.Position; set => file.Position = value; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            try
            {
                var read = await file.ReadAsync(buffer, cancellationToken);
                onRead();
                return read;
            }
            catch (IOException ex)
            {
                Failure = ex.Message;
                throw;
            }
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) => file.Read(buffer, offset, count);
        public override long Seek(long offset, SeekOrigin origin) => file.Seek(offset, origin);
        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    public void Dispose()
    {
        _http.Dispose();
        _handler.Dispose();
    }
}
