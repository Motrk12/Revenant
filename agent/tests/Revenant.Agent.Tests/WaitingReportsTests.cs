using Microsoft.Extensions.Logging.Abstractions;
using Revenant.Agent.Communication;
using Revenant.Agent.Configuration;
using Xunit;

namespace Revenant.Agent.Tests;

public sealed class WaitingReportsTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "revenant-waiting-" + Guid.NewGuid().ToString("N"));

    private WaitingReports Reports(long most = 10_000_000) => new(_folder, most, NullLogger.Instance);

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    /// <summary>Reports whose host names say in which order they were made.</summary>
    private void Fill(WaitingReports reports, int count, Action<EventBatch>? more = null)
    {
        for (var n = 0; n < count; n++)
        {
            var before = Files().ToHashSet();
            var batch = new EventBatch { Hostname = $"{n}", CapturedAt = DateTimeOffset.UtcNow };
            more?.Invoke(batch);
            Assert.True(reports.Add(batch));
            foreach (var added in Files().Except(before))
            {
                File.SetLastWriteTimeUtc(added, DateTime.UtcNow.AddHours(-1).AddSeconds(n));
            }
        }
    }

    private IEnumerable<string> Files() => Directory.Exists(_folder) ? Directory.GetFiles(_folder, "*.json") : [];

    [Fact]
    public async Task The_oldest_go_first_and_what_arrived_is_gone()
    {
        var reports = Reports();
        Fill(reports, 30);
        var sent = new List<string?>();
        await reports.SendAsync((b, _) => { sent.Add(b.Hostname); return Task.FromResult(Delivery.Received); }, TestContext.Current.CancellationToken);
        Assert.Equal(Enumerable.Range(0, 25).Select(n => $"{n}"), sent);
        Assert.Equal(5, reports.Count);
    }

    [Fact]
    public async Task Reports_the_server_refuses_do_not_hold_up_the_others()
    {
        var reports = Reports();
        Fill(reports, 40);
        var arrived = new List<string?>();
        Task<Delivery> Send(EventBatch b, CancellationToken ct)
        {
            if (int.Parse(b.Hostname!) < 30)
            {
                return Task.FromResult(Delivery.Refused);
            }

            arrived.Add(b.Hostname);
            return Task.FromResult(Delivery.Received);
        }

        await reports.SendAsync(Send, TestContext.Current.CancellationToken);
        await reports.SendAsync(Send, TestContext.Current.CancellationToken);
        Assert.Equal(10, arrived.Count);
        Assert.Equal(0, reports.Count);
        Assert.Equal(30, Directory.GetFiles(Path.Combine(_folder, "refused")).Length);
    }

    [Fact]
    public async Task One_the_server_stumbles_over_goes_behind_the_others_and_is_tried_again()
    {
        var reports = Reports();
        Fill(reports, 30);
        var arrived = new List<string?>();
        var broken = true;
        Task<Delivery> Send(EventBatch b, CancellationToken ct)
        {
            if (broken && int.Parse(b.Hostname!) < 25)
            {
                return Task.FromResult(Delivery.Failed);
            }

            arrived.Add(b.Hostname);
            return Task.FromResult(Delivery.Received);
        }

        await reports.SendAsync(Send, TestContext.Current.CancellationToken);
        Assert.Empty(arrived);
        await reports.SendAsync(Send, TestContext.Current.CancellationToken);
        Assert.Equal(["25", "26", "27", "28", "29"], arrived);
        broken = false;
        await reports.SendAsync(Send, TestContext.Current.CancellationToken);
        Assert.Equal(30, arrived.Count);
    }

    [Fact]
    public async Task Nothing_more_is_tried_while_the_server_cannot_be_reached()
    {
        var reports = Reports();
        Fill(reports, 3);
        var tries = 0;
        await reports.SendAsync((_, _) => { tries++; return Task.FromResult(Delivery.NotNow); }, TestContext.Current.CancellationToken);
        Assert.Equal(1, tries);
        Assert.Equal(3, reports.Count);
    }

    [Fact]
    public async Task A_report_that_was_cut_off_is_set_aside()
    {
        var reports = Reports();
        Fill(reports, 2);
        File.WriteAllText(Files().First(), "{\"hostname\": \"PC");
        var arrived = 0;
        await reports.SendAsync((_, _) => { arrived++; return Task.FromResult(Delivery.Received); }, TestContext.Current.CancellationToken);
        Assert.Equal((1, 0), (arrived, reports.Count));
    }

    [Fact]
    public async Task A_full_folder_forgets_what_the_PC_did_but_never_what_was_backed_up()
    {
        const int limit = 200_000;
        var reports = Reports(limit);
        Fill(reports, 60, b =>
        {
            b.Features.Add(new FeatureSample { Kind = "network", Values = Enumerable.Repeat(0.123456, 800).ToArray() });
            b.Events.Add(new AgentEvent { Type = "process", Payload = new() { ["image"] = "a.exe" } });
            if (int.Parse(b.Hostname!) % 2 == 0)
            {
                b.Events.Add(new AgentEvent { Type = "file_version", Payload = new() { ["path"] = $"C:/{b.Hostname}.txt" } });
            }
            else if (int.Parse(b.Hostname!) % 3 == 0)
            {
                b.Found.Add(new FoundFileDto { Path = $"C:/{b.Hostname}.txt" });
            }
        });
        Assert.InRange(Files().Sum(f => new FileInfo(f).Length), 1, limit);

        var arrived = new List<EventBatch>();
        while (reports.Count > 0)
        {
            await reports.SendAsync((b, _) => { arrived.Add(b); return Task.FromResult(Delivery.Received); }, TestContext.Current.CancellationToken);
        }

        Assert.Equal(30, arrived.Count(b => b.Events.Any(e => e.Type == "file_version")));
        Assert.Equal(10, arrived.Count(b => b.Found.Count == 1));
        Assert.Equal("59", arrived[^1].Hostname);
        Assert.Single(arrived[^1].Features); // the newest are complete
        Assert.Empty(arrived[0].Features);
        Assert.Equal(arrived.Select(b => int.Parse(b.Hostname!)).Order(), arrived.Select(b => int.Parse(b.Hostname!)));
    }

    [Theory]
    [InlineData(422, Delivery.Refused)]
    [InlineData(413, Delivery.Refused)]
    [InlineData(500, Delivery.Failed)]
    [InlineData(503, Delivery.NotNow)]
    [InlineData(403, Delivery.NotNow)]
    [InlineData(200, Delivery.Received)]
    public async Task What_an_answer_of_the_server_means_for_a_report(int status, Delivery expected)
    {
        using var server = new PretendServer(_ => (status, "{}"));
        var options = new AgentOptions { BackendUrl = server.Url };
        using var backend = new BackendClient(options, new VaultKey(options), NullLogger<BackendClient>.Instance);
        Assert.Equal(expected, await backend.DeliverAsync(new EventBatch(), TestContext.Current.CancellationToken));
    }
}
