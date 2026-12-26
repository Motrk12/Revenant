using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Revenant.Agent.Backup;
using Revenant.Agent.Communication;
using Revenant.Agent.Configuration;
using Xunit;

namespace Revenant.Agent.Tests;

public class BackendClientTests
{
    [Theory]
    [InlineData("""{"endpoint_id": 1, "accepted_events": 3, "detections": []}""", 1)]
    [InlineData("""{"accepted_events": 0}""", 0)]
    [InlineData("""{"endpoint_id": "one"}""", 0)]
    [InlineData("[1]", 0)]
    [InlineData("not json", 0)]
    public void ReadsTheEndpointIdTheBackendAssigned(string reply, int expected)
    {
        // Vault versions filed under any other id are invisible to recovery.
        Assert.Equal(expected, BackendClient.ParseAssignedEndpointId(reply));
    }

    private static (BackendClient Client, VaultKey Key, AgentOptions Options) Agent(PretendServer server, string key = "the shared key")
    {
        var options = new AgentOptions
        {
            BackendUrl = server.Url, VaultUrl = server.Url, VaultToken = key, ClientCertPath = "none", CaCertPath = "none",
        };
        var vaultKey = new VaultKey(options);
        return (new BackendClient(options, vaultKey, NullLogger<BackendClient>.Instance), vaultKey, options);
    }

    [Fact]
    public void AKeyIsNamedByTheStartOfItsSha256()
    {
        // SHA-256 of "abc", from the standard: the server computes the same.
        Assert.Equal("ba7816bf8f01cfea", new VaultKey(new AgentOptions { VaultToken = "abc" }).Fingerprint);
    }

    [Fact]
    public async Task AKeyTheServerSendsIsUsedForTheNextFile()
    {
        var ct = TestContext.Current.CancellationToken;
        var file = Path.GetTempFileName();
        using var server = new PretendServer(path => (200,
            path == "/api/v1/events" ? """{"endpoint_id": 5, "vault_token": "rv1.5.0.mine"}""" : "{}"));
        var (client, key, options) = Agent(server);
        using var backend = client;
        using var vault = new VaultClient(options, key);
        await vault.PushAsync(5, file, "sha", canWait: false, ct);

        // A report that waited on the disk says which key the agent has now, not which it had then.
        var waited = JsonSerializer.Deserialize<EventBatch>(JsonSerializer.Serialize(new EventBatch { VaultKey = "long ago" }))!;
        Assert.True(await backend.SendBatchAsync(waited, ct));
        Assert.Equal("rv1.5.0.mine", key.Current);
        await vault.PushAsync(5, file, "sha", canWait: false, ct);
        Assert.True(await backend.SendBatchAsync(new EventBatch(), ct));

        var asked = server.Asked.ToArray();
        Assert.Equal(["Bearer the shared key", "Bearer rv1.5.0.mine"],
            asked.Where(a => a.Path == "/v1/versions/stream").Select(a => a.Authorization));
        Assert.Equal([new VaultKey(new AgentOptions { VaultToken = "the shared key" }).Fingerprint, key.Fingerprint],
            asked.Where(a => a.Path == "/api/v1/events").Select(a => (string?)JsonNode.Parse(a.Body)!["vault_key"]));
        File.Delete(file);
    }

    [Fact]
    public async Task ADisconnectedPcSaysWhyAndDoesNotKeepAsking()
    {
        var ct = TestContext.Current.CancellationToken;
        const string why = "This PC was disconnected on the server. Connect it again with a new code.";
        using var server = new PretendServer(_ => (403, JsonSerializer.Serialize(new { detail = why })));
        using var backend = Agent(server).Client;

        Assert.False(await backend.SendBatchAsync(new EventBatch(), ct));
        Assert.Equal(why, backend.Refused);
        Assert.Equal(0, backend.UnreachableInARow); // it is there: looking for it on the network would be no use
        Assert.NotNull(backend.LastContact);

        Assert.Null(await backend.GetCommandsAsync(wait: true, [], ct)); // null makes the command loop wait
        Assert.False(await backend.SendBatchAsync(new EventBatch(), ct));
        Assert.Single(server.Asked);
    }

    [Fact]
    public async Task TheCommandCheckNoticesItToo()
    {
        var ct = TestContext.Current.CancellationToken;
        using var server = new PretendServer(_ => (403, "a proxy's page"));
        using var backend = Agent(server).Client;

        Assert.Null(await backend.GetCommandsAsync(wait: true, [], ct));
        Assert.Contains("Connect it again", backend.Refused);
    }

    [Fact]
    public async Task AnyOtherErrorIsNotAboutThisPc()
    {
        var ct = TestContext.Current.CancellationToken;
        using var server = new PretendServer(_ => (500, "{}"));
        using var backend = Agent(server).Client;

        Assert.False(await backend.SendBatchAsync(new EventBatch(), ct));
        Assert.Null(backend.Refused);
        Assert.False(await backend.SendBatchAsync(new EventBatch(), ct));
        Assert.Equal(2, server.Asked.Count);
    }
}
