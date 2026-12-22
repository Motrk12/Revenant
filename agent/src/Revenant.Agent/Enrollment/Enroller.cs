using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Revenant.Agent.Enrollment;

/// <summary>
/// First-run enrollment. Instead of copying certificates on a USB stick, the agent generates its own
/// EC P-256 key pair and a certificate signing request, sends the request to the management server with a
/// one-time code, and receives a CA-signed certificate plus everything else it needs. The private
/// key never leaves this machine. The result is written exactly where normal start-up reads it:
/// <c>certs\agent.pfx</c>, <c>certs\ca.crt</c>, <c>certs\command-signing.pub</c> and
/// <c>appsettings.json</c>.
/// </summary>
public static class Enroller
{
    /// <summary>A fresh key pair and the PEM certificate request to send for it.</summary>
    public static (string CsrPem, ECDsa Key) CreateRequest()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        // The common name here is a placeholder: the management server sets the real identity, so the endpoint
        // cannot choose to impersonate another. Only the public key is taken from this request.
        var request = new CertificateRequest("CN=revenant-agent", key, HashAlgorithmName.SHA256);
        return (request.CreateSigningRequestPem(), key);
    }

    /// <summary>The JSON body posted to <c>/api/v1/enroll</c>.</summary>
    public static string RequestBody(string code, string csrPem) =>
        JsonSerializer.Serialize(new EnrollRequest { Code = code, Csr = csrPem });

    public static EnrollResult ParseResult(string json) =>
        JsonSerializer.Deserialize<EnrollResult>(json)
        ?? throw new InvalidOperationException("the enrollment response was empty");

    /// <summary>
    /// Write the issued identity and a ready-to-run configuration into <paramref name="installDir"/>.
    /// Starts in sandbox mode: the operator turns that off deliberately, once connected.
    /// </summary>
    public static void WriteBundle(string installDir, ECDsa key, EnrollResult result, string protectedFolder)
    {
        var certsDir = Path.Combine(installDir, "certs");
        Directory.CreateDirectory(certsDir);

        using var issued = X509Certificate2.CreateFromPem(result.CertificatePem);
        using var withKey = issued.CopyWithPrivateKey(key);
        // Password-less PKCS#12, as gen-certs produces: a password here would have to ship beside
        // the file it protects. The file is 0600-equivalent by living in the agent's own folder.
        File.WriteAllBytes(Path.Combine(certsDir, "agent.pfx"), withKey.Export(X509ContentType.Pkcs12));
        File.WriteAllText(Path.Combine(certsDir, "ca.crt"), result.CaPem);
        File.WriteAllText(Path.Combine(certsDir, "command-signing.pub"), result.CommandSigningPubPem);

        File.WriteAllText(Path.Combine(installDir, "appsettings.json"), AppSettings(result, protectedFolder));
    }

    private static string AppSettings(EnrollResult result, string protectedFolder)
    {
        var doc = new
        {
            Logging = new
            {
                LogLevel = new Dictionary<string, string>
                {
                    ["Default"] = "Information",
                    ["Microsoft.Hosting.Lifetime"] = "Information",
                },
            },
            Agent = new
            {
                ProtectedFolders = new[] { protectedFolder },
                result.BackendUrl,
                result.VaultUrl,
                EndpointId = 0,
                ClientCertPath = "certs/agent.pfx",
                ClientCertPassword = "",
                CaCertPath = "certs/ca.crt",
                CommandPublicKeyPath = "certs/command-signing.pub",
                VaultToken = result.VaultToken,
                BatchIntervalSeconds = 5,
                SandboxMode = true,
                CaptureNetwork = true,  // watch the PC's own traffic for network attacks (needs the service's admin rights)
                SpoolDirectory = "spool",
            },
        };
        return JsonSerializer.Serialize(doc, new JsonSerializerOptions { WriteIndented = true });
    }
}

public sealed class EnrollRequest
{
    [JsonPropertyName("code")] public string Code { get; set; } = "";
    [JsonPropertyName("csr")] public string Csr { get; set; } = "";
}

public sealed class EnrollResult
{
    [JsonPropertyName("common_name")] public string CommonName { get; set; } = "";
    [JsonPropertyName("certificate_pem")] public string CertificatePem { get; set; } = "";
    [JsonPropertyName("ca_pem")] public string CaPem { get; set; } = "";
    [JsonPropertyName("command_signing_pub_pem")] public string CommandSigningPubPem { get; set; } = "";
    [JsonPropertyName("vault_token")] public string VaultToken { get; set; } = "";
    [JsonPropertyName("backend_url")] public string BackendUrl { get; set; } = "";
    [JsonPropertyName("vault_url")] public string VaultUrl { get; set; } = "";
    [JsonPropertyName("warning")] public string? Warning { get; set; }
}
