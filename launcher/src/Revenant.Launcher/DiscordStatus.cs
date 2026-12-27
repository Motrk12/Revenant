using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Revenant.Launcher;

/// <summary>
/// Shows on the Discord profile of whoever is signed in to Discord on this computer that Revenant is
/// running, the way a game is shown. Off until DISCORD_APP_ID is in infra\.env.
///
/// It talks to the Discord program on this computer over its local pipe, and Discord passes it on. All
/// that is said is one fixed line and how long Revenant has been running: nothing about PCs, addresses
/// or incidents. The name shown comes from the Discord application the number belongs to.
///
/// Revenant never depends on it. Discord may be missing, start later or be restarted.
/// </summary>
public sealed class DiscordStatus : IDisposable
{
    public const string Setting = "DISCORD_APP_ID";
    public const string Details = "Intrusion detection and file recovery";

    private const int Handshake = 0, Frame = 1, Close = 2, Ping = 3, Pong = 4;
    private const int InvalidApplication = 4000;
    private const int LongestFrame = 1 << 20;
    private static readonly TimeSpan AnswerWithin = TimeSpan.FromSeconds(10);

    private readonly string _application;
    private readonly string _pipeName;
    private readonly TimeSpan _retry;
    private readonly Action<string> _say;
    private readonly Action<string> _warn;
    private readonly long _startedAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _work;
    private bool _said;

    private DiscordStatus(string application, Action<string> say, Action<string> warn, string pipeName, TimeSpan retry)
    {
        (_application, _say, _warn, _pipeName, _retry) = (application, say, warn, pipeName, retry);
        _work = Task.Run(RunAsync);
    }

    /// <returns>Null when it is not switched on, or the setting is not an application number.</returns>
    public static DiscordStatus? Start(IReadOnlyDictionary<string, string> env, Action<string> say, Action<string> warn,
        string pipeName = "discord-ipc-", TimeSpan? retry = null)
    {
        if (!env.TryGetValue(Setting, out var application) || application.Length == 0)
        {
            return null;
        }

        if (application.Length is < 17 or > 20 || !application.All(char.IsAsciiDigit))
        {
            warn($"Discord: {Setting} in infra\\.env must be the application ID from discord.com/developers, a number with 17 to 20 digits");
            return null;
        }

        return new DiscordStatus(application, say, warn, pipeName, retry ?? TimeSpan.FromSeconds(15));
    }

    /// <summary>Discord takes the status away as soon as the pipe is closed.</summary>
    public void Dispose()
    {
        _stop.Cancel();
        _work.Wait(TimeSpan.FromSeconds(2));
    }

    private async Task RunAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                if (!await ShowAsync())
                {
                    return;
                }
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or UnauthorizedAccessException or JsonException
                or InvalidOperationException or OperationCanceledException)
            {
                // Discord is not there, was closed, or said something unexpected: later again
            }

            try
            {
                await Task.Delay(_retry, _stop.Token);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    /// <returns>False when trying again would change nothing.</returns>
    private async Task<bool> ShowAsync()
    {
        // Looked up first: connecting to a pipe that is not there would keep asking for it.
        var name = Directory.EnumerateFiles(@"\\.\pipe\").Select(Path.GetFileName)
            .Where(n => n!.StartsWith(_pipeName, StringComparison.Ordinal)).Order(StringComparer.Ordinal).FirstOrDefault();
        if (name is null)
        {
            return true;
        }

        await using var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(2000, _stop.Token);
        await WriteAsync(pipe, Handshake, new JsonObject { ["v"] = 1, ["client_id"] = _application });
        var asked = false;
        while (true)
        {
            var (kind, message) = await ReadAsync(pipe, asked ? Timeout.InfiniteTimeSpan : AnswerWithin);
            switch (kind)
            {
                case Ping:
                    await WriteAsync(pipe, Pong, message);
                    break;
                case Close:
                    return !Refused((int?)message["code"]);
                case Frame when (string?)message["evt"] == "ERROR":
                    _warn("Discord did not accept the status, so your profile does not show Revenant");
                    return false;
                case Frame when !asked:
                    await WriteAsync(pipe, Frame, Activity());
                    asked = true;
                    break;
                case Frame when !_said:
                    _said = true;
                    _say("discord   your profile shows that Revenant is running");
                    break;
            }
        }
    }

    private bool Refused(int? code)
    {
        if (code == InvalidApplication)
        {
            _warn($"Discord does not know the application in {Setting} (infra\\.env), so your profile does not show Revenant");
        }

        return code == InvalidApplication;
    }

    private JsonObject Activity() => new()
    {
        ["cmd"] = "SET_ACTIVITY",
        ["nonce"] = Guid.NewGuid().ToString(),
        ["args"] = new JsonObject
        {
            ["pid"] = Environment.ProcessId,
            ["activity"] = new JsonObject
            {
                ["details"] = Details,
                ["timestamps"] = new JsonObject { ["start"] = _startedAt },
            },
        },
    };

    // A message is its kind and its length, four bytes each with the lowest first, and then JSON.
    private async Task WriteAsync(Stream pipe, int kind, JsonNode message)
    {
        var json = System.Text.Encoding.UTF8.GetBytes(message.ToJsonString());
        var bytes = new byte[8 + json.Length];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, kind);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(4), json.Length);
        json.CopyTo(bytes, 8);
        await pipe.WriteAsync(bytes, _stop.Token);
        await pipe.FlushAsync(_stop.Token);
    }

    private async Task<(int Kind, JsonNode Message)> ReadAsync(Stream pipe, TimeSpan within)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
        limit.CancelAfter(within);
        var head = new byte[8];
        await pipe.ReadExactlyAsync(head, limit.Token);
        var length = BinaryPrimitives.ReadInt32LittleEndian(head.AsSpan(4));
        if (length is < 0 or > LongestFrame)
        {
            throw new IOException("not a message from Discord");
        }

        var json = new byte[length];
        await pipe.ReadExactlyAsync(json, limit.Token);
        return (BinaryPrimitives.ReadInt32LittleEndian(head), JsonNode.Parse(json) as JsonObject
            ?? throw new JsonException("not a message from Discord"));
    }
}
