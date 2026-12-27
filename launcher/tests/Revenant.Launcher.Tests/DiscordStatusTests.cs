using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace Revenant.Launcher.Tests;

/// <summary>Against a stand-in for Discord on a pipe of its own; the real one is never touched.</summary>
public class DiscordStatusTests
{
    private const string Application = "123456789012345678";
    private static readonly TimeSpan Soon = TimeSpan.FromSeconds(10);
    private readonly string _pipe = $"revenant-test-{Guid.NewGuid():N}-";
    private readonly BlockingCollection<string> _said = [];
    private readonly BlockingCollection<string> _warned = [];

    private DiscordStatus? Start(string? application = Application)
    {
        var env = new Dictionary<string, string>();
        if (application is not null)
        {
            env[DiscordStatus.Setting] = application;
        }

        return DiscordStatus.Start(env, _said.Add, _warned.Add, _pipe, TimeSpan.FromMilliseconds(50));
    }

    private NamedPipeServerStream Discord() =>
        new(_pipe + "0", PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);

    private static async Task<(int Kind, JsonNode Message)> ReadAsync(Stream pipe)
    {
        var head = new byte[8];
        await pipe.ReadExactlyAsync(head).AsTask().WaitAsync(Soon);
        var json = new byte[BinaryPrimitives.ReadInt32LittleEndian(head.AsSpan(4))];
        await pipe.ReadExactlyAsync(json).AsTask().WaitAsync(Soon);
        return (BinaryPrimitives.ReadInt32LittleEndian(head), JsonNode.Parse(json)!);
    }

    private static async Task WriteAsync(Stream pipe, int kind, string json)
    {
        var text = Encoding.UTF8.GetBytes(json);
        var bytes = new byte[8 + text.Length];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, kind);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(4), text.Length);
        text.CopyTo(bytes, 8);
        await pipe.WriteAsync(bytes);
    }

    private static async Task<JsonNode> WelcomeAsync(NamedPipeServerStream discord)
    {
        await discord.WaitForConnectionAsync().WaitAsync(Soon);
        var (kind, hello) = await ReadAsync(discord);
        Assert.Equal(0, kind);
        Assert.Equal(Application, (string?)hello["client_id"]);
        Assert.Equal(1, (int)hello["v"]!);
        await WriteAsync(discord, 1, """{"cmd":"DISPATCH","evt":"READY","data":{"v":1}}""");
        (kind, var activity) = await ReadAsync(discord);
        Assert.Equal(1, kind);
        return activity;
    }

    [Fact]
    public async Task Says_that_Revenant_runs_and_nothing_else()
    {
        await using var discord = Discord();
        using var status = Start();
        var sent = await WelcomeAsync(discord);

        Assert.Equal("SET_ACTIVITY", (string?)sent["cmd"]);
        Assert.Equal(Environment.ProcessId, (int)sent["args"]!["pid"]!);
        var activity = sent["args"]!["activity"]!.AsObject();
        Assert.Equal(["details", "timestamps"], activity.Select(p => p.Key));
        Assert.Equal(DiscordStatus.Details, (string?)activity["details"]);
        var started = DateTimeOffset.FromUnixTimeMilliseconds((long)activity["timestamps"]!["start"]!);
        Assert.InRange(DateTimeOffset.UtcNow - started, TimeSpan.Zero, TimeSpan.FromMinutes(1));

        Assert.Empty(_said);
        await WriteAsync(discord, 1, """{"cmd":"SET_ACTIVITY","evt":null,"data":{}}""");
        Assert.True(_said.TryTake(out _, Soon));

        await WriteAsync(discord, 3, """{"n":7}""");
        var (kind, pong) = await ReadAsync(discord);
        Assert.Equal((4, 7), (kind, (int)pong["n"]!));
        Assert.Empty(_warned);
    }

    [Fact]
    public async Task Closing_ends_the_connection_at_once()
    {
        await using var discord = Discord();
        var status = Start()!;
        await WelcomeAsync(discord);
        status.Dispose();
        Assert.Equal(0, await discord.ReadAsync(new byte[1]).AsTask().WaitAsync(Soon));
    }

    [Fact]
    public async Task Comes_back_when_Discord_starts_later_or_again()
    {
        using var status = Start();
        await Task.Delay(200);
        for (var time = 0; time < 2; time++)
        {
            await using var discord = Discord();
            await WelcomeAsync(discord);
        }

        Assert.Empty(_warned);
    }

    [Fact]
    public async Task An_application_Discord_does_not_know_is_said_once()
    {
        await using var discord = Discord();
        using var status = Start();
        await discord.WaitForConnectionAsync().WaitAsync(Soon);
        await ReadAsync(discord);
        await WriteAsync(discord, 2, """{"code":4000,"message":"Invalid Client ID"}""");
        Assert.True(_warned.TryTake(out var warning, Soon));
        Assert.Contains(DiscordStatus.Setting, warning);
        Assert.Equal(0, await discord.ReadAsync(new byte[1]).AsTask().WaitAsync(Soon));
    }

    [Fact]
    public async Task Nonsense_from_the_pipe_is_survived()
    {
        using var status = Start();
        foreach (var length in new[] { -1, int.MaxValue })
        {
            await using var other = Discord();
            await other.WaitForConnectionAsync().WaitAsync(Soon);
            await ReadAsync(other);
            var head = new byte[8];
            BinaryPrimitives.WriteInt32LittleEndian(head.AsSpan(4), length);
            await other.WriteAsync(head);
            Assert.Equal(0, await other.ReadAsync(new byte[1]).AsTask().WaitAsync(Soon));
        }

        await using var discord = Discord();
        await WelcomeAsync(discord);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("Revenant", true)]
    [InlineData("12345", true)]
    public void Is_off_without_an_application(string? application, bool warned)
    {
        Assert.Null(Start(application));
        Assert.Equal(warned ? 1 : 0, _warned.Count);
    }
}
