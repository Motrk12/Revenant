using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Revenant.Agent.Communication;
using Revenant.Agent.Configuration;
using Xunit;

namespace Revenant.Agent.Tests;

public class ServerTrustTests
{
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuth = "1.3.6.1.5.5.7.3.2";

    private static X509Certificate2 Ca(string name = "Revenant Test CA")
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    private static X509Certificate2 Leaf(X509Certificate2 ca, string commonName, string usage)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], false));
        // An address the management server no longer has: the check must not care.
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Parse("192.168.1.2"));
        request.CertificateExtensions.Add(san.Build());
        return request.Create(ca, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30),
            RandomNumberGenerator.GetBytes(8));
    }

    [Fact]
    public void TheServerCertificateIsTrustedWhateverAddressItLists()
    {
        using var ca = Ca();
        using var server = Leaf(ca, BackendClient.ServerCommonName, ServerAuth);
        Assert.True(BackendClient.IsTrustedServer(server, ca));
    }

    [Fact]
    public void AnotherAgentsCertificateCannotPoseAsTheServer()
    {
        // Same CA, but issued for a client: an agent's own certificate, even one named like the server.
        using var ca = Ca();
        using var agent = Leaf(ca, BackendClient.ServerCommonName, ClientAuth);
        Assert.False(BackendClient.IsTrustedServer(agent, ca));
    }

    [Fact]
    public void AServerCertificateWithAnotherNameIsRefused()
    {
        using var ca = Ca();
        using var other = Leaf(ca, "some-other-server", ServerAuth);
        Assert.False(BackendClient.IsTrustedServer(other, ca));
    }

    [Fact]
    public void AServerFromAnotherCaIsRefused()
    {
        using var ours = Ca();
        using var theirs = Ca("Somebody Else's CA");
        using var server = Leaf(theirs, BackendClient.ServerCommonName, ServerAuth);
        Assert.False(BackendClient.IsTrustedServer(server, ours));
    }
}

public class ServerDiscoveryTests
{
    private static readonly IPAddress Server = IPAddress.Parse("192.168.1.149");
    private const string OurCa = "3f1a2b";

    // The exact shape revenant_backend.discovery.answer sends.
    private static byte[] Reply(string ca = OurCa, string service = "revenant", int version = 1) => Encoding.UTF8.GetBytes(
        $$"""{"service":"{{service}}","version":{{version}},"agent_api_port":8443,"vault_port":8100,"console_port":8000,"ca_sha256":"{{ca}}"}""");

    [Fact]
    public void AnAnswerCarryingOurCaGivesTheNewAddresses()
    {
        var found = ServerDiscovery.Parse(Reply(), Server, OurCa.ToUpperInvariant());
        Assert.NotNull(found);
        Assert.Equal("https://192.168.1.149:8443", found!.BackendUrl);
        Assert.Equal("https://192.168.1.149:8100", found.VaultUrl); // the vault speaks TLS on the network
        Assert.Equal("http://192.168.1.149:8000", found.ConsoleUrl);
    }

    [Fact]
    public void AnAnswerFromAnotherRevenantInstallIsIgnored()
    {
        Assert.Null(ServerDiscovery.Parse(Reply(ca: "99aa00"), Server, OurCa));
    }

    [Fact]
    public void JunkAndOtherServicesAreIgnored()
    {
        Assert.Null(ServerDiscovery.Parse(Encoding.UTF8.GetBytes("hello"), Server, OurCa));
        Assert.Null(ServerDiscovery.Parse(Reply(service: "printer"), Server, OurCa));
        Assert.Null(ServerDiscovery.Parse(Reply(version: 2), Server, OurCa));
        Assert.Null(ServerDiscovery.Parse(Encoding.UTF8.GetBytes("""{"service":"revenant","version":1}"""), Server, OurCa));
    }

    [Fact]
    public void BeforeEnrollmentAnyRevenantServerIsOffered()
    {
        // No CA yet: the window shows the address and the person confirms it.
        Assert.NotNull(ServerDiscovery.Parse(Reply(ca: "anything"), Server, expectedCaSha256: null));
    }

    [Fact]
    public void TheFingerprintIsTheSha256OfTheCaDerBytes()
    {
        var dir = Directory.CreateTempSubdirectory();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ca = new CertificateRequest("CN=fp", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
        var path = Path.Combine(dir.FullName, "ca.crt");
        File.WriteAllText(path, ca.ExportCertificatePem());

        Assert.Equal(Convert.ToHexString(SHA256.HashData(ca.RawData)).ToLowerInvariant(), ServerDiscovery.CaFingerprint(path));
        Assert.Null(ServerDiscovery.CaFingerprint(Path.Combine(dir.FullName, "missing.crt")));
    }
}

public class AgentSettingsFileTests
{
    private static string Settings(string json)
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory().FullName, "appsettings.json");
        File.WriteAllText(path, json);
        return path;
    }

    [Fact]
    public void ANewServerAddressIsWrittenAndEverythingElseKept()
    {
        var path = Settings("""
            {"Logging":{"LogLevel":{"Default":"Information"}},
             "Agent":{"BackendUrl":"https://192.168.1.2:8443","VaultUrl":"http://192.168.1.2:8100",
                      "VaultToken":"the shared one","SandboxMode":true,"ProtectedFolders":["C:\\ProtectedData"]}}
            """);

        AgentSettingsFile.SetServer(path, "https://192.168.1.149:8443", "http://192.168.1.149:8100");
        AgentSettingsFile.SetVaultToken(path, "rv1.5.0.mine");

        var root = JsonNode.Parse(File.ReadAllText(path))!;
        Assert.Equal("https://192.168.1.149:8443", (string?)root["Agent"]!["BackendUrl"]);
        Assert.Equal("http://192.168.1.149:8100", (string?)root["Agent"]!["VaultUrl"]);
        Assert.Equal("rv1.5.0.mine", (string?)root["Agent"]!["VaultToken"]);
        Assert.True((bool)root["Agent"]!["SandboxMode"]!);
        Assert.Equal("Information", (string?)root["Logging"]!["LogLevel"]!["Default"]);
        Assert.False(File.Exists(path + ".tmp"));
    }

    [Fact]
    public void ModeAndFoldersRoundTrip()
    {
        var path = Settings("""{"Agent":{"SandboxMode":true}}""");
        AgentSettingsFile.SetSandboxMode(path, false);
        AgentSettingsFile.SetProtectedFolders(path, [@"C:\ProtectedData", @"D:\Projects"]);

        var read = AgentSettingsFile.Read(path);
        Assert.False(read.SandboxMode);
        Assert.Equal([@"C:\ProtectedData", @"D:\Projects"], read.ProtectedFolders);
    }

    [Fact]
    public void AMissingOrBrokenFileReadsAsDefaults()
    {
        Assert.Equal("https://localhost:8443", AgentSettingsFile.Read(@"Z:\nowhere\appsettings.json").BackendUrl);
        Assert.Empty(AgentSettingsFile.Read(Settings("{ not json")).ProtectedFolders);
    }

    [Fact]
    public void ABatchKnowsHowOldItIsAndKeepsItThroughTheSpool()
    {
        var captured = DateTimeOffset.Parse("2026-10-27T16:00:00Z");
        var batch = new EventBatch { CapturedAt = captured };
        var spooled = System.Text.Json.JsonSerializer.Deserialize<EventBatch>(System.Text.Json.JsonSerializer.Serialize(batch))!;

        Assert.Equal(captured, spooled.CapturedAt);
        Assert.Equal(600, spooled.AgeAt(captured.AddMinutes(10)));
        Assert.Equal(0, spooled.AgeAt(captured.AddSeconds(-5))); // a clock step back is not a negative age
        Assert.Null(new EventBatch().AgeAt(captured)); // spooled by an older agent: unknown here
    }

    [Fact]
    public void StatusRoundTripsThroughItsFile()
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory().FullName, AgentStatus.FileName);
        AgentStatus.Write(path, new AgentStatus { Connected = true, BackendUrl = "https://192.168.1.149:8443", WaitingBatches = 3, Refused = "disconnected" });

        var read = AgentStatus.Read(path)!;
        Assert.True(read.Connected);
        Assert.Equal(3, read.WaitingBatches);
        Assert.Equal("disconnected", read.Refused);
        Assert.Null(AgentStatus.Read(path + ".missing"));
    }
}
