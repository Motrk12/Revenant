using System.Net;
using Revenant.Agent.Execution;
using Xunit;

namespace Revenant.Agent.Tests;

/// <summary>Windows Firewall as far as Revenant uses it. Nothing here reaches the real one.</summary>
internal sealed class FakeFirewall : IDisposable
{
    public const string Server = "https://192.168.1.128:8443";
    private readonly string _state = Path.Combine(Directory.CreateTempSubdirectory("revenant-firewall-").FullName, "isolated.json");

    public FakeFirewall() => Firewall = Restarted();

    public Firewall Firewall { get; private set; }

    /// <summary>The rules that are in force: name and the rest.</summary>
    public List<(string Name, string Rule)> Rules { get; } = [];

    public int Changes { get; private set; }
    public bool Refuses { get; set; }
    public bool RefusesToAdd { get; set; }

    public LocalNetwork Network { get; set; } = new(
        [(IPAddress.Parse("192.168.1.20"), 24), (IPAddress.Parse("fe80::20"), 64)],
        [IPAddress.Parse("192.168.1.1")], [IPAddress.Parse("8.8.8.8")], [IPAddress.Parse("192.168.1.2")]);

    /// <summary>The agent after a restart: it knows only what is on the disk and in the firewall.</summary>
    public Firewall Restarted() => Firewall = new Firewall(Netsh, () => Network, _state);

    public bool HasNote => File.Exists(_state);

    public void Dispose() => Directory.Delete(Path.GetDirectoryName(_state)!, recursive: true);

    private bool Netsh(string arguments)
    {
        const string start = "advfirewall firewall ";
        Assert.StartsWith(start, arguments);
        var verb = arguments[start.Length..].Split(" rule name=")[0];
        var rest = arguments[(arguments.IndexOf("name=", StringComparison.Ordinal) + 5)..];
        var end = rest.StartsWith('"') ? rest.IndexOf('"', 1) + 1 : rest.IndexOf(' ') is > 0 and var space ? space : rest.Length;
        var (name, rule) = (rest[..end], rest[end..].Trim());
        if (verb == "show")
        {
            return Rules.Any(r => r.Name == name);
        }

        if (Refuses)
        {
            return false;
        }

        Changes++;
        if (verb == "delete")
        {
            return Rules.RemoveAll(r => r.Name == name) > 0;
        }

        Assert.Equal("add", verb);
        if (RefusesToAdd)
        {
            return false;
        }

        Rules.Add((name, rule));
        return true;
    }

    /// <summary>Whether a packet between this PC and another computer is stopped.</summary>
    public bool Stops(string dir, string protocol, string remote, int remotePort = 0) =>
        Rules.Where(r => r.Name != Firewall.SensorRule).Select(r => r.Rule.Split(' ').Select(p => p.Split('=', 2)).ToDictionary(p => p[0], p => p[1])).Any(r =>
            r["dir"] == dir && r["action"] == "block"
            && (!r.TryGetValue("protocol", out var p) || p == protocol)
            && (!r.TryGetValue("remoteport", out var ports) || Within(ports, port => int.Parse(port), remotePort))
            && Within(r["remoteip"], a => IPAddress.Parse(a), IPAddress.Parse(remote)));

    private static bool Within(string list, Func<string, int> parse, int value) =>
        list.Split(',').Select(r => r.Split('-')).Any(r => parse(r[0]) <= value && value <= parse(r[^1]));

    private static bool Within(string list, Func<string, IPAddress> parse, IPAddress value) =>
        list.Split(',').Select(r => r.Split('-')).Any(r =>
            parse(r[0]).AddressFamily == value.AddressFamily && Compare(parse(r[0]), value) <= 0 && Compare(value, parse(r[^1])) <= 0);

    private static int Compare(IPAddress a, IPAddress b) => a.GetAddressBytes().AsSpan().SequenceCompareTo(b.GetAddressBytes());
}

public class IsolationTests
{
    private const string Server = FakeFirewall.Server;
    private static readonly string[] Both = ["out", "in"];

    [Fact]
    public void OnlyTheManagementServerCanBeReached()
    {
        using var pc = new FakeFirewall();
        var result = pc.Firewall.Isolate([Server, "https://192.168.1.128:8100", "not a url"]);
        Assert.Equal(new ExecutionResult(true, "isolated; still reachable: 192.168.1.128"), result);

        foreach (var dir in Both)
        {
            foreach (var protocol in new[] { "tcp", "udp", "icmpv4", "41", "47" })
            {
                Assert.False(pc.Stops(dir, protocol, "192.168.1.128", 8443));
                foreach (var other in new[] { "0.0.0.1", "192.168.1.127", "192.168.1.129", "10.0.0.5", "172.16.3.4", "8.8.8.8", "203.0.113.9", "192.168.1.255" })
                {
                    Assert.True(pc.Stops(dir, protocol, other, 443), $"{dir} {protocol} {other}");
                }
            }

            Assert.True(pc.Stops(dir, "tcp", "2001:db8::1", 443));
            Assert.True(pc.Stops(dir, "udp", "ff02::1", 5353));
        }
    }

    [Fact]
    public void ItKeepsItsAddressAndFindsAServerThatMoved()
    {
        using var pc = new FakeFirewall();
        pc.Firewall.Isolate([Server]);
        foreach (var dir in Both)
        {
            foreach (var near in new[] { "192.168.1.1", "192.168.1.77", "255.255.255.255", "192.168.1.255" })
            {
                Assert.False(pc.Stops(dir, "udp", near, 67)); // asking the router for an address
                Assert.False(pc.Stops(dir, "udp", near, 8444)); // asking where the server is
                Assert.True(pc.Stops(dir, "udp", near, 53));
                Assert.True(pc.Stops(dir, "udp", near, 66));
                Assert.True(pc.Stops(dir, "udp", near, 8445));
                Assert.True(pc.Stops(dir, "tcp", near, 8444));
            }

            Assert.True(pc.Stops(dir, "udp", "203.0.113.9", 67)); // not a way out of the local network
            Assert.True(pc.Stops(dir, "udp", "203.0.113.9", 8444));
        }
    }

    [Fact]
    public void ANetworkWithPublicAddressesCountsAsLocalToo()
    {
        using var pc = new FakeFirewall { Network = new([(IPAddress.Parse("203.0.113.20"), 24)], [], [], [IPAddress.Parse("198.51.100.7")]) };
        pc.Firewall.Isolate([Server]);
        Assert.False(pc.Stops("out", "udp", "203.0.113.1", 67));
        Assert.False(pc.Stops("in", "udp", "198.51.100.7", 67));
        Assert.True(pc.Stops("out", "tcp", "203.0.113.1", 80));
        Assert.True(pc.Stops("out", "udp", "198.51.100.8", 67));
    }

    [Fact]
    public void TheRulesFollowTheServerAlsoAfterARestart()
    {
        using var pc = new FakeFirewall();
        pc.Firewall.KeepIsolationCurrent([Server]);
        Assert.Equal(0, pc.Changes); // not isolated: nothing to do

        pc.Firewall.Isolate([Server]);
        var changes = pc.Changes;
        pc.Firewall.KeepIsolationCurrent([Server]);
        pc.Restarted().KeepIsolationCurrent([Server]);
        Assert.Equal(changes, pc.Changes); // still right

        pc.Restarted().KeepIsolationCurrent(["https://192.168.1.50:8443"]);
        Assert.False(pc.Stops("out", "tcp", "192.168.1.50", 8443));
        Assert.True(pc.Stops("out", "tcp", "192.168.1.128", 8443)); // that address may be anybody now
    }

    [Fact]
    public void AnotherNetworkRenewsTheRules()
    {
        using var pc = new FakeFirewall();
        pc.Firewall.Isolate([Server]);
        pc.Network = pc.Network with { Own = [(IPAddress.Parse("203.0.113.20"), 24)] };
        pc.Firewall.KeepIsolationCurrent([Server]);
        Assert.False(pc.Stops("out", "udp", "203.0.113.1", 67));
    }

    [Fact]
    public void AnIsolationThatWasTakenOutByHandStaysOut()
    {
        using var pc = new FakeFirewall();
        pc.Firewall.Isolate([Server]);
        pc.Rules.Clear();
        pc.Firewall.KeepIsolationCurrent(["https://192.168.1.50:8443"]);
        pc.Restarted().KeepIsolationCurrent([Server]);
        Assert.Empty(pc.Rules);
        Assert.False(pc.HasNote);
    }

    [Fact]
    public void TheIsolationOfAnOlderAgentIsTakenOver()
    {
        using var pc = new FakeFirewall();
        pc.Rules.Add((Isolation.RuleName, "dir=out action=block remoteip=0.0.0.0-255.255.255.255"));
        pc.Firewall.KeepIsolationCurrent([Server]);
        Assert.False(pc.Stops("out", "udp", "192.168.1.1", 67));
        Assert.False(pc.Stops("out", "tcp", "192.168.1.128", 8443));
        Assert.True(pc.Stops("out", "tcp", "8.8.8.8", 443));
    }

    [Fact]
    public void AServerThatCannotBeLookedUpKeepsItsLastAddress()
    {
        using var pc = new FakeFirewall();
        pc.Firewall.Isolate([Server]);
        pc.Firewall.KeepIsolationCurrent(["https://no-such-server.invalid:8443"]);
        Assert.False(pc.Stops("out", "tcp", "192.168.1.128", 8443));
    }

    [Fact]
    public void ARefusalIsReportedAndTriedAgain()
    {
        using var pc = new FakeFirewall { Refuses = true };
        Assert.False(pc.Firewall.Isolate([Server]).Success);
        Assert.Empty(pc.Rules);

        pc.Refuses = false;
        pc.Firewall.Isolate([Server]);
        pc.Refuses = true;
        pc.Firewall.KeepIsolationCurrent(["https://192.168.1.50:8443"]);
        pc.Refuses = false;
        pc.Firewall.KeepIsolationCurrent(["https://192.168.1.50:8443"]);
        Assert.False(pc.Stops("out", "tcp", "192.168.1.50", 8443));

        // The old rules are gone and the new ones refused: this PC is still meant to be isolated.
        pc.RefusesToAdd = true;
        pc.Firewall.KeepIsolationCurrent([Server]);
        Assert.Empty(pc.Rules);
        pc.RefusesToAdd = false;
        pc.Firewall.KeepIsolationCurrent([Server]);
        Assert.True(pc.Stops("out", "tcp", "8.8.8.8", 443));
        Assert.False(pc.Stops("out", "tcp", "192.168.1.128", 8443));
    }
}

public class BlockTests
{
    private static ExecutionResult Block(FakeFirewall pc, string target) => pc.Firewall.Block(target, [FakeFirewall.Server]);

    [Fact]
    public void AnAttackerIsBlockedBothWaysOnce()
    {
        using var pc = new FakeFirewall();
        Assert.True(Block(pc, "192.168.1.66").Success);
        Assert.Equal("blocked 192.168.1.66 (in and out)", Block(pc, "::ffff:192.168.1.66").Detail);
        Assert.True(pc.Stops("in", "tcp", "192.168.1.66", 80) && pc.Stops("out", "udp", "192.168.1.66", 80));
        Assert.Equal(2, pc.Rules.Count);
        Assert.False(pc.Stops("in", "tcp", "192.168.1.67", 80));
    }

    [Theory]
    [InlineData("192.168.1.128", "management server")]
    [InlineData("::ffff:192.168.1.128", "management server")]
    [InlineData("192.168.1.20", "this PC itself")]
    [InlineData("fe80::20%7", "this PC itself")]
    [InlineData("127.0.0.1", "this PC itself")]
    [InlineData("127.8.8.8", "this PC itself")]
    [InlineData("::1", "this PC itself")]
    [InlineData("0.0.0.0", "this PC itself")]
    [InlineData("::", "this PC itself")]
    [InlineData("192.168.1.1", "router")]
    [InlineData("8.8.8.8", "DNS server")]
    [InlineData("192.168.1.2", "has its address from")]
    [InlineData("255.255.255.255", "address for many")]
    [InlineData("192.168.1.255", "address for many")]
    [InlineData("224.0.0.251", "address for many")]
    [InlineData("239.255.255.250", "address for many")]
    [InlineData("ff02::fb", "address for many")]
    [InlineData("192.168.1.66 dir=in", "not an IP address")]
    [InlineData("example.com", "not an IP address")]
    public void WhatThisPcNeedsIsNeverBlocked(string target, string why)
    {
        using var pc = new FakeFirewall();
        var result = Block(pc, target);
        Assert.False(result.Success);
        Assert.StartsWith("refused", result.Detail);
        Assert.Contains(why, result.Detail);
        Assert.Equal(0, pc.Changes);
    }

    [Fact]
    public void AnOrderUsesTheServersAddressOfNow()
    {
        using var lab = new GuardLab();
        using var pc = new FakeFirewall();
        var executor = GuardLab.Executor(lab.Guard(), pc.Firewall); // its settings say localhost
        Assert.False(executor.Execute(GuardLab.Command("block_ip", "192.168.1.128"), null, [FakeFirewall.Server]).Success);
        Assert.True(executor.Execute(GuardLab.Command("isolate", "PC-01"), null, [FakeFirewall.Server]).Success);
        Assert.False(pc.Stops("out", "tcp", "192.168.1.128", 8443));
    }

    [Fact]
    public void ThisPcsNetworkCanBeRead()
    {
        var network = LocalNetwork.Current();
        Assert.All(network.Own, o => Assert.Equal("is this PC itself", network.WhyNotBlock(o.Address)));
        Assert.All(network.Gateways, g => Assert.NotNull(network.WhyNotBlock(g)));
    }
}
