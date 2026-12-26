using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Revenant.Agent.Configuration;
using Revenant.Agent.Enrollment;
using Xunit;

namespace Revenant.Agent.Tests;

/// <summary>Connecting a PC that was connected before, on folders made for the test.</summary>
public sealed class ReconnectTests : IDisposable
{
    private const string Prefix = "revenant: this request comes from the same PC\n"; // as the server checks it
    private readonly string _root = Path.Combine(Path.GetTempPath(), "revenant-reconnect-" + Guid.NewGuid().ToString("N"));

    private string Old => Path.Combine(_root, "old");
    private string New => Path.Combine(_root, "new");
    private string Folder => Path.Combine(_root, "protected");
    private string OldExe => Path.Combine(Old, "Revenant.Agent.exe");

    public ReconnectTests() => Directory.CreateDirectory(New);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    /// <summary>An installation in Active mode that protects one folder and has reports waiting.</summary>
    private void Install(string folder)
    {
        Directory.CreateDirectory(Path.Combine(folder, "certs"));
        Directory.CreateDirectory(Path.Combine(folder, "spool"));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new CertificateRequest("CN=agent-old", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-400), DateTimeOffset.UtcNow.AddDays(-3)); // expired is no matter
        File.WriteAllBytes(Path.Combine(folder, "certs", "agent.pfx"), certificate.Export(X509ContentType.Pkcs12));
        File.WriteAllText(Path.Combine(folder, "certs", "ca.crt"), "old ca");
        File.WriteAllText(Path.Combine(folder, "appsettings.json"), JsonSerializer.Serialize(new
        {
            Logging = new { LogLevel = new { Default = "Debug" } },
            Agent = new
            {
                ProtectedFolders = new[] { @"D:\Work" },
                BackendUrl = "https://10.0.0.1:8443",
                VaultUrl = "https://10.0.0.1:8100",
                VaultToken = "old key",
                ClientCertPath = "elsewhere/mine.pfx",
                ClientCertPassword = "secret",
                SandboxMode = false,
                CaptureNetwork = false,
                BatchIntervalSeconds = 9,
                SpoolDirectory = "spool",
            },
        }));
        File.WriteAllText(Path.Combine(folder, "stored-files.jsonl"), "what is stored");
        File.WriteAllText(Path.Combine(folder, "done-commands.json"), "{}");
        File.WriteAllText(Path.Combine(folder, "protected-folders.json"), "[]");
        File.WriteAllText(Path.Combine(folder, "spool", "1.json"), "a report");
    }

    private static EnrollResult Result(ECDsa key, bool reconnected)
    {
        using var certificate = new CertificateRequest("CN=agent-old", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(397));
        return new EnrollResult
        {
            CommonName = "agent-old",
            CertificatePem = certificate.ExportCertificatePem(),
            CaPem = "new ca",
            CommandSigningPubPem = "new pub",
            VaultToken = "new key",
            BackendUrl = "https://10.0.0.2:8443",
            VaultUrl = "https://10.0.0.2:8100",
            Reconnected = reconnected,
        };
    }

    private static JsonNode Agent(string folder) => JsonNode.Parse(File.ReadAllText(Path.Combine(folder, "appsettings.json")))!["Agent"]!;

    private static string[] Folders(string folder) => AgentSettingsFile.Read(Path.Combine(folder, "appsettings.json")).ProtectedFolders;

    // ------------------------------------------------------------------ proving it
    [Fact]
    public void TheRequestIsSignedWithTheOldKeyTheWayTheServerChecksIt()
    {
        Install(Old);
        var (csr, key) = Enroller.CreateRequest();
        using var k = key;

        var proof = PreviousInstallation.Find(New, OldExe)!.Prove(csr)!;

        using var certificate = X509Certificate2.CreateFromPem(proof.Certificate);
        Assert.Equal("CN=agent-old", certificate.Subject);
        var signature = Convert.FromBase64String(proof.Signature);
        Assert.Equal(0x30, signature[0]); // a DER sequence, not the 64 plain bytes .NET makes by default
        using var oldKey = certificate.GetECDsaPublicKey()!;
        Assert.True(oldKey.VerifyData(Encoding.UTF8.GetBytes(Prefix + csr), signature,
            HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        Assert.False(oldKey.VerifyData(Encoding.UTF8.GetBytes(Prefix + Enroller.CreateRequest().CsrPem), signature,
            HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

        using var body = JsonDocument.Parse(Enroller.RequestBody("ab-cd", csr, proof));
        Assert.Equal(csr, body.RootElement.GetProperty("csr").GetString());
        Assert.Equal(proof.Certificate, body.RootElement.GetProperty("previous").GetProperty("certificate").GetString());
        Assert.Equal(proof.Signature, body.RootElement.GetProperty("previous").GetProperty("signature").GetString());
    }

    [Fact]
    public void ThisFolderComesBeforeTheInstalledOneAndNeitherMayBeMissed()
    {
        Assert.Null(PreviousInstallation.Find(New, null)); // the first time on this PC
        Assert.Null(PreviousInstallation.Find(New, OldExe));
        Install(Old);
        Assert.Equal(Old, PreviousInstallation.Find(New, OldExe)!.Folder);
        Install(New);
        Assert.Equal(New, PreviousInstallation.Find(New, OldExe)!.Folder);
        File.WriteAllText(Path.Combine(New, "certs", "agent.pfx"), "damaged");
        Assert.Equal(Old, PreviousInstallation.Find(New, OldExe)!.Folder);
    }

    [Fact]
    public void ACertificateWithAnotherKindOfKeyIsNoProof()
    {
        Install(Old);
        using var rsa = RSA.Create(2048);
        using var certificate = new CertificateRequest("CN=agent-old", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        File.WriteAllBytes(Path.Combine(Old, "certs", "agent.pfx"), certificate.Export(X509ContentType.Pkcs12));

        Assert.Null(PreviousInstallation.Find(New, OldExe));
        using var body = JsonDocument.Parse(Enroller.RequestBody("ab-cd", "CSR", null));
        Assert.False(body.RootElement.TryGetProperty("previous", out _));
    }

    // ------------------------------------------------------------------ what stays
    [Fact]
    public void AKnownPcKeepsItsSettingsAndItsListOfStoredFiles()
    {
        Install(Old);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        Enroller.WriteBundle(New, key, Result(key, reconnected: true), Folder, PreviousInstallation.Find(New, OldExe));

        var agent = Agent(New);
        Assert.Equal("https://10.0.0.2:8443", (string?)agent["BackendUrl"]);
        Assert.Equal("https://10.0.0.2:8100", (string?)agent["VaultUrl"]);
        Assert.Equal("new key", (string?)agent["VaultToken"]);
        Assert.Equal("certs/agent.pfx", (string?)agent["ClientCertPath"]); // where the new one was written
        Assert.Equal("", (string?)agent["ClientCertPassword"]);
        Assert.False((bool)agent["SandboxMode"]!);
        Assert.False((bool)agent["CaptureNetwork"]!);
        Assert.Equal(9, (int)agent["BatchIntervalSeconds"]!);
        Assert.Equal([@"D:\Work", Folder], Folders(New));
        Assert.Equal("Debug", (string?)JsonNode.Parse(File.ReadAllText(Path.Combine(New, "appsettings.json")))!["Logging"]!["LogLevel"]!["Default"]);

        Assert.Equal("what is stored", File.ReadAllText(Path.Combine(New, "stored-files.jsonl")));
        Assert.True(File.Exists(Path.Combine(New, "done-commands.json")));
        Assert.True(File.Exists(Path.Combine(New, "protected-folders.json")));
        Assert.Equal("a report", File.ReadAllText(Path.Combine(New, "spool", "1.json")));
        Assert.True(File.Exists(Path.Combine(Old, "certs", "agent.pfx"))); // the old folder is left alone
    }

    [Fact]
    public void AFileThatCannotBeCarriedOverIsNoReasonToFail()
    {
        Install(Old);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using (new FileStream(Path.Combine(Old, "stored-files.jsonl"), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Enroller.WriteBundle(New, key, Result(key, reconnected: true), Folder, PreviousInstallation.Find(New, OldExe));
        }

        Assert.False(File.Exists(Path.Combine(New, "stored-files.jsonl")));
        Assert.True(File.Exists(Path.Combine(New, "spool", "1.json")));
    }

    [Fact]
    public void APcTheServerDoesNotKnowStartsAnew()
    {
        Install(Old);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        Enroller.WriteBundle(New, key, Result(key, reconnected: false), Folder, PreviousInstallation.Find(New, OldExe));

        Assert.True((bool)Agent(New)["SandboxMode"]!);
        Assert.Equal([Folder], Folders(New));
        Assert.False(File.Exists(Path.Combine(New, "stored-files.jsonl")));
        Assert.False(Directory.Exists(Path.Combine(New, "spool")));
    }

    [Fact]
    public void AKnownPcWithoutItsOldFilesGetsTheUsualSettings()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256); // Windows was installed anew

        Enroller.WriteBundle(New, key, Result(key, reconnected: true), Folder);

        Assert.True((bool)Agent(New)["SandboxMode"]!);
        Assert.Equal([Folder], Folders(New));
    }

    [Theory]
    [InlineData(@"D:\Work", new[] { @"D:\Work" })]
    [InlineData(@"d:\work\", new[] { @"D:\Work" })]
    [InlineData(@"D:\Work\reports", new[] { @"D:\Work" })]
    [InlineData(@"D:\Workshop", new[] { @"D:\Work", @"D:\Workshop" })]
    public void AFolderThatIsProtectedAlreadyIsNotAddedAgain(string chosen, string[] expected)
    {
        static string? With(string folder, string had) => AgentSettingsFile.Reconnected(
            JsonSerializer.Serialize(new { Agent = new { ProtectedFolders = new[] { had } } }), new Dictionary<string, string>(), folder);
        Assert.Equal(expected, AgentSettingsFile.Parse(With(chosen, @"D:\Work")).ProtectedFolders);
        Assert.Equal([@"D:\"], AgentSettingsFile.Parse(With(chosen, @"D:\")).ProtectedFolders); // the whole drive
    }

    [Theory]
    [InlineData(null)]
    [InlineData("not json")]
    [InlineData("""{"Logging":{}}""")]
    public void SettingsThatCannotBeReadAreNotKept(string? json) =>
        Assert.Null(AgentSettingsFile.Reconnected(json, new Dictionary<string, string>(), @"D:\Work"));

    // ------------------------------------------------------------------ when it fails
    [Fact]
    public void AFailureHalfWayLeavesTheOldConnectionWhole()
    {
        Install(New);
        var before = Directory.EnumerateFiles(New, "*", SearchOption.AllDirectories).ToDictionary(f => f, File.ReadAllBytes);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using (new FileStream(Path.Combine(New, "appsettings.json"), FileMode.Open, FileAccess.Read, FileShare.Read)) // the last one
        {
            var previous = PreviousInstallation.Find(New, null);
            var ex = Assert.Throws<IOException>(() => Enroller.WriteBundle(New, key, Result(key, reconnected: true), Folder, previous));
            Assert.Contains("nothing was changed", ex.Message);
        }

        Assert.Equal(before, Directory.EnumerateFiles(New, "*", SearchOption.AllDirectories).ToDictionary(f => f, File.ReadAllBytes));
    }

    [Fact]
    public async Task WhatFailsOnThisPcFailsBeforeTheCodeIsUsed()
    {
        using var server = new PretendServer(_ => (200, "{}"));
        File.WriteAllText(Folder, "a file where the folder should be");
        var output = new StringWriter();

        Assert.Equal(1, await EnrollCommand.RunAsync(new EnrollArgs("code", server.Url, Folder), New, null, output));
        Assert.Equal(1, await EnrollCommand.RunAsync(new EnrollArgs("code", server.Url, "Work"), New, null, output));

        Assert.Empty(server.Asked);
        Assert.Contains("the whole path", output.ToString());
        Assert.Empty(Directory.EnumerateFiles(New, "*", SearchOption.AllDirectories));
    }

    // ------------------------------------------------------------------ all of it
    [Fact]
    public async Task TheConsoleCommandConnectsAKnownPcAgain()
    {
        Install(Old);
        // The certificate has to fit the key the command made up, so the answer is built from its request.
        PretendServer? server = null;
        using (server = new PretendServer(_ =>
        {
            var csr = JsonNode.Parse(server!.Asked.Last().Body)!["csr"]!.ToString();
            var request = CertificateRequest.LoadSigningRequestPem(csr, HashAlgorithmName.SHA256);
            using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var generator = X509SignatureGenerator.CreateForECDsa(caKey);
            using var issued = new CertificateRequest(new X500DistinguishedName("CN=agent-old"), request.PublicKey, HashAlgorithmName.SHA256)
                .Create(new X500DistinguishedName("CN=ca"), generator, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1), [1]);
            using var any = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var result = Result(any, reconnected: true);
            result.CertificatePem = issued.ExportCertificatePem();
            return (200, JsonSerializer.Serialize(result));
        }))
        {
            var output = new StringWriter();
            Assert.Equal(0, await EnrollCommand.RunAsync(new EnrollArgs("ab-cd", server.Url, Folder), New, OldExe, output));

            var (path, _, body) = Assert.Single(server.Asked);
            Assert.Equal("/api/v1/enroll", path);
            Assert.Contains("BEGIN CERTIFICATE", JsonNode.Parse(body)!["previous"]!["certificate"]!.ToString());
            Assert.Contains("its backups and its history go on", output.ToString());
            Assert.True(Directory.Exists(Folder));
            Assert.Equal([@"D:\Work", Folder], Folders(New));
            Assert.NotNull(PreviousInstallation.Find(New, null)); // the new certificate has its key
        }
    }
}
