using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Revenant.Agent.Configuration;

namespace Revenant.Agent.Enrollment;

/// <summary>
/// Connects this PC to a server. Instead of copying certificates on a USB stick, the agent generates its
/// own EC P-256 key pair and a certificate signing request, sends the request to the management server
/// with a one-time code, and receives a CA-signed certificate plus everything else it needs. The private
/// key never leaves this machine. The result is written exactly where normal start-up reads it:
/// <c>certs\agent.pfx</c>, <c>certs\ca.crt</c>, <c>certs\command-signing.pub</c> and
/// <c>appsettings.json</c>.
///
/// A PC that was connected before signs the request with its old key as well. The server then knows it is
/// the same one and lets its history and its backups go on, instead of taking it for a new PC.
/// </summary>
public static class Enroller
{
    // Keep in step with SAME_PC_PREFIX in the server's security/ca.py.
    private static readonly byte[] SamePcPrefix = "revenant: this request comes from the same PC\n"u8.ToArray();

    /// <summary>
    /// Everything that could go wrong on this PC, tried before the code is used up: the folder to protect
    /// is made if it is not there, and the program's own folder must take the new certificate.
    /// </summary>
    public static void CheckThisPc(string installDir, string protectedFolder)
    {
        if (!Path.IsPathFullyQualified(protectedFolder))
        {
            throw new IOException(@"Give the whole path of the folder to protect, for example C:\ProtectedData.");
        }

        Directory.CreateDirectory(protectedFolder);
        var certs = Path.Combine(installDir, "certs");
        Directory.CreateDirectory(certs);
        foreach (var folder in new[] { installDir, certs })
        {
            var probe = Path.Combine(folder, Guid.NewGuid().ToString("N") + ".tmp");
            File.WriteAllText(probe, "");
            File.Delete(probe);
        }
    }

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
    public static string RequestBody(string code, string csrPem, PreviousConnection? previous = null) =>
        JsonSerializer.Serialize(new EnrollRequest { Code = code, Csr = csrPem, Previous = previous });

    /// <summary>The proof that a request comes from the PC that has <paramref name="key"/>, in base64.</summary>
    public static string SignedByPreviousKey(ECDsa key, string csrPem) => Convert.ToBase64String(key.SignData(
        [.. SamePcPrefix, .. Encoding.UTF8.GetBytes(csrPem)], HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

    public static EnrollResult ParseResult(string json) =>
        JsonSerializer.Deserialize<EnrollResult>(json)
        ?? throw new InvalidOperationException("the enrollment response was empty");

    /// <summary>
    /// Write the issued identity and a ready-to-run configuration into <paramref name="installDir"/>: all
    /// of it, or, when something goes wrong, nothing. A new PC starts in sandbox mode, which the operator
    /// turns off deliberately, once connected. One the server recognised keeps the settings it had.
    /// </summary>
    /// <param name="previous">The installation this PC was connected with before; its agent has stopped.</param>
    /// <exception cref="IOException">Nothing has changed.</exception>
    public static void WriteBundle(
        string installDir, ECDsa key, EnrollResult result, string protectedFolder, PreviousInstallation? previous = null)
    {
        var certsDir = Path.Combine(installDir, "certs");
        Directory.CreateDirectory(certsDir);
        var kept = result.Reconnected
            ? AgentSettingsFile.Reconnected(previous?.Settings, Connection(result), protectedFolder)
            : null;

        using var issued = X509Certificate2.CreateFromPem(result.CertificatePem);
        using var withKey = issued.CopyWithPrivateKey(key);
        // Password-less PKCS#12, as gen-certs produces: a password here would have to ship beside
        // the file it protects. The file is 0600-equivalent by living in the agent's own folder.
        ReplaceTogether(
        [
            (Path.Combine(certsDir, "agent.pfx"), withKey.Export(X509ContentType.Pkcs12)),
            (Path.Combine(certsDir, "ca.crt"), Encoding.UTF8.GetBytes(result.CaPem)),
            (Path.Combine(certsDir, "command-signing.pub"), Encoding.UTF8.GetBytes(result.CommandSigningPubPem)),
            (Path.Combine(installDir, "appsettings.json"), Encoding.UTF8.GetBytes(kept ?? AppSettings(result, protectedFolder))),
        ]);
        if (result.Reconnected)
        {
            previous?.CarryOver(installDir);
        }
    }

    /// <summary>What a new connection changes in the settings.</summary>
    private static Dictionary<string, string> Connection(EnrollResult result) => new()
    {
        ["BackendUrl"] = result.BackendUrl,
        ["VaultUrl"] = result.VaultUrl,
        ["VaultToken"] = result.VaultToken,
        ["ClientCertPath"] = "certs/agent.pfx",
        ["ClientCertPassword"] = "",
        ["CaCertPath"] = "certs/ca.crt",
        ["CommandPublicKeyPath"] = "certs/command-signing.pub",
    };

    /// <summary>
    /// Replace these files, or none: a new certificate beside the old settings would connect to nothing.
    /// All of them are on the disk before the first one is touched, and what follows is only renaming.
    /// </summary>
    private static void ReplaceTogether(IReadOnlyList<(string Path, byte[] Content)> files)
    {
        var done = new Stack<Action>(); // how to take back what was done
        try
        {
            foreach (var (path, content) in files)
            {
                File.WriteAllBytes(path + ".new", content);
            }

            foreach (var (path, _) in files)
            {
                if (File.Exists(path))
                {
                    File.Move(path, path + ".old", overwrite: true);
                    done.Push(() => File.Move(path + ".old", path));
                }

                File.Move(path + ".new", path);
                done.Push(() => File.Delete(path));
            }

            Discard(files, ".old"); // only now: until here they are the way back
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            while (done.TryPop(out var takeBack))
            {
                takeBack();
            }

            throw new IOException($"The new connection could not be saved, and nothing was changed on this PC: {ex.Message}", ex);
        }
        finally
        {
            Discard(files, ".new");
        }
    }

    private static void Discard(IReadOnlyList<(string Path, byte[] Content)> files, string ending)
    {
        foreach (var (path, _) in files)
        {
            try
            {
                File.Delete(path + ending);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // in use; the next connection writes over it
            }
        }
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

    [JsonPropertyName("previous"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public PreviousConnection? Previous { get; set; }
}

/// <summary>How a PC shows the server that it was connected before: the certificate it had, and the new
/// request signed with the key that belongs to it.</summary>
public sealed class PreviousConnection
{
    [JsonPropertyName("certificate")] public string Certificate { get; set; } = "";
    [JsonPropertyName("signature")] public string Signature { get; set; } = "";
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

    /// <summary>The server knew this PC: its history and its backups go on.</summary>
    [JsonPropertyName("reconnected")] public bool Reconnected { get; set; }

    [JsonPropertyName("warning")] public string? Warning { get; set; }
}
