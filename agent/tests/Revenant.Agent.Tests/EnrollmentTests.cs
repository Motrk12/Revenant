using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Revenant.Agent.Enrollment;
using Xunit;

namespace Revenant.Agent.Tests;

public class EnrollmentTests
{
    [Fact]
    public void ParsesTheEnrollCommandLine()
    {
        var args = EnrollArgs.Parse(["--enroll", "ab-cd-ef", "--server", "http://192.168.1.128:8000/"]);
        Assert.NotNull(args);
        Assert.Equal("ab-cd-ef", args.Code);
        Assert.Equal("http://192.168.1.128:8000", args.Server); // trailing slash trimmed
        Assert.Equal(@"C:\ProtectedData", args.ProtectedFolder);

        Assert.Null(EnrollArgs.Parse(["run"])); // no --enroll: a normal run
        Assert.Throws<ArgumentException>(() => EnrollArgs.Parse(["--enroll", "code"])); // no --server
    }

    [Fact]
    public void CreatesAValidClientKeyRequest()
    {
        var (csrPem, key) = Enroller.CreateRequest();
        using (key)
        {
            var csr = CertificateRequest.LoadSigningRequestPem(
                csrPem, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default);
            Assert.StartsWith("CN=", csr.SubjectName.Name);
            Assert.Equal("1.2.840.10045.2.1", csr.PublicKey.Oid.Value); // EC public key
        }
    }

    [Fact]
    public void WritesACompleteBundleTheAgentCanStartFrom()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var (_, key) = Enroller.CreateRequest();
            using var k = key;
            var result = new EnrollResult
            {
                CommonName = "agent-pc02",
                CertificatePem = IssueCertFor(k),
                CaPem = "-----BEGIN CERTIFICATE-----\nZmFrZS1jYQ==\n-----END CERTIFICATE-----\n",
                CommandSigningPubPem = "-----BEGIN PUBLIC KEY-----\nZmFrZQ==\n-----END PUBLIC KEY-----\n",
                VaultToken = "write-only-token",
                BackendUrl = "https://192.168.1.128:8443",
                VaultUrl = "http://192.168.1.128:8100",
            };

            Enroller.WriteBundle(dir, k, result, @"C:\ProtectedData");

            // The client certificate round-trips and keeps its private key, so mTLS can use it.
            using var pfx = new X509Certificate2(Path.Combine(dir, "certs", "agent.pfx"));
            Assert.True(pfx.HasPrivateKey);
            Assert.Equal("CN=agent-pc02", pfx.Subject);
            Assert.Equal(result.CaPem, File.ReadAllText(Path.Combine(dir, "certs", "ca.crt")));
            Assert.Equal(result.CommandSigningPubPem,
                File.ReadAllText(Path.Combine(dir, "certs", "command-signing.pub")));

            using var settings = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "appsettings.json")));
            var agent = settings.RootElement.GetProperty("Agent");
            Assert.Equal("https://192.168.1.128:8443", agent.GetProperty("BackendUrl").GetString());
            Assert.Equal("http://192.168.1.128:8100", agent.GetProperty("VaultUrl").GetString());
            Assert.Equal("write-only-token", agent.GetProperty("VaultToken").GetString());
            Assert.True(agent.GetProperty("SandboxMode").GetBoolean()); // starts safe
            Assert.Equal(@"C:\ProtectedData", agent.GetProperty("ProtectedFolders")[0].GetString());
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void RequestBodyIsTheCodeAndCsr()
    {
        using var doc = JsonDocument.Parse(Enroller.RequestBody("ab-cd", "CSRPEM"));
        Assert.Equal("ab-cd", doc.RootElement.GetProperty("code").GetString());
        Assert.Equal("CSRPEM", doc.RootElement.GetProperty("csr").GetString());
    }

    // Stand in for the management server's CA-signed certificate: a self-signed cert for the same key, which is
    // all WriteBundle needs to pair with the private key and export a PKCS#12.
    private static string IssueCertFor(ECDsa key)
    {
        var request = new CertificateRequest("CN=agent-pc02", key, HashAlgorithmName.SHA256);
        using var cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(397));
        return cert.ExportCertificatePem();
    }
}
