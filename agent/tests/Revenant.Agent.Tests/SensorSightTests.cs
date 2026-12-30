using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Revenant.Agent.Configuration;
using Revenant.Agent.Execution;
using Revenant.Agent.Monitoring;
using Xunit;

namespace Revenant.Agent.Tests;

/// <summary>Whether the network sensor sees what arrives. On this project's own laptop it did not: Windows
/// Firewall showed it only what the PC sent, and no attack from another device would have been noticed.</summary>
public class SensorSightTests
{
    private const string Pc = "192.168.1.4", Web = "142.250.1.1", Neighbour = "192.168.1.50";
    private const string Agent = @"C:\Program Files\Revenant\Revenant.Agent.exe";
    private const byte SynAck = Packet.Syn | Packet.Ack;

    /// <summary>What the sensor makes of these packets when nothing more comes.</summary>
    private static FlowState Flow(params byte[][] packets)
    {
        var table = new FlowTable();
        for (var i = 0; i < packets.Length; i++)
        {
            Assert.True(PacketParser.TryParse(packets[i], i, out var p));
            Assert.Null(table.Offer(p));
        }

        return Assert.Single(table.Expired(60_000_000));
    }

    private static FlowState Half() => Flow(
        Packet.Tcp(Pc, 50000, Web, 443, Packet.Syn), Packet.Tcp(Pc, 50000, Web, 443, Packet.Ack));

    private static FlowState Whole(string client, string server) => Flow(
        Packet.Tcp(client, 50000, server, 443, Packet.Syn), Packet.Tcp(server, 443, client, 50000, SynAck),
        Packet.Tcp(client, 50000, server, 443, Packet.Ack));

    private static IncomingCheck After(int times, Func<FlowState> flow)
    {
        var check = new IncomingCheck();
        for (var i = 0; i < times; i++)
        {
            check.Add(flow());
        }

        return check;
    }

    [Fact]
    public void ManyConnectionsSeenFromOneSideOnlyMeanSomethingIsHidden()
    {
        Assert.False(After(IncomingCheck.Enough - 1, Half).Hidden);
        Assert.True(After(IncomingCheck.Enough, Half).Hidden);
    }

    [Theory]
    [InlineData(Pc, Web)]
    [InlineData(Neighbour, Pc)]
    public void OneConnectionSeenFromBothSidesShowsThatNothingIs(string client, string server)
    {
        var check = After(IncomingCheck.Enough, Half);
        check.Add(Whole(client, server));
        Assert.False(check.Hidden);
        check.Add(Half()); // counted from the beginning again
        Assert.False(check.Hidden);
    }

    [Fact]
    public void WhatHasNoAnswerProvesNothing()
    {
        // Nobody there, a question over UDP, and a program on this PC that asks another one on it.
        Assert.False(After(100, () => Flow(Packet.Tcp(Pc, 50000, Web, 443, Packet.Syn))).Hidden);
        Assert.False(After(100, () => Flow(Packet.Udp(Pc, 50000, Web, 53))).Hidden);
        Assert.False(After(100, () => Flow(
            Packet.Tcp(Pc, 50000, Pc, 55566, Packet.Syn), Packet.Tcp(Pc, 50000, Pc, 55566, Packet.Ack))).Hidden);
    }

    [Fact]
    public void TheRuleIsForTheAgentAloneAndIsThereOnce()
    {
        using var pc = new FakeFirewall();
        Assert.True(pc.Firewall.ShowIncoming(@"D:\old\Revenant.Agent.exe"));
        Assert.True(pc.Firewall.ShowIncoming(Agent));
        Assert.Equal((Firewall.SensorRule, $"dir=in action=allow program=\"{Agent}\""), Assert.Single(pc.Rules));

        pc.Firewall.HideIncoming(Agent);
        Assert.Empty(pc.Rules);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(@"C:\Program Files\dotnet\dotnet.exe")] // every .NET program there is
    public void NoRuleForAProgramOthersShare(string? program)
    {
        using var pc = new FakeFirewall();
        Assert.False(pc.Firewall.ShowIncoming(program));
        Assert.Empty(pc.Rules);
    }

    [Fact]
    public void AWindowsFirewallThatRefusesIsReported()
    {
        using var pc = new FakeFirewall { RefusesToAdd = true };
        Assert.False(pc.Firewall.ShowIncoming(Agent));
    }

    [Fact]
    public void BlockingAndIsolationStayInForceBesideIt()
    {
        using var pc = new FakeFirewall();
        pc.Firewall.ShowIncoming(Agent);
        Assert.True(pc.Firewall.Block(Neighbour, [FakeFirewall.Server]).Success);
        Assert.True(pc.Firewall.Isolate([FakeFirewall.Server]).Success);
        Assert.True(pc.Stops("in", "tcp", Neighbour, 443));
        Assert.True(pc.Stops("in", "tcp", Web, 443));

        // Turning the sensor off and on again touches neither.
        var others = pc.Rules.Count - 1;
        pc.Firewall.HideIncoming(Agent);
        Assert.Equal(others, pc.Rules.Count);
        pc.Firewall.ShowIncoming(Agent);
        Assert.Equal(others + 1, pc.Rules.Count);
    }

    [Fact]
    public void ASensorThatIsOffLeavesNoRule()
    {
        using var pc = new FakeFirewall();
        pc.Firewall.ShowIncoming(Environment.ProcessPath);
        using var monitor = new NetworkMonitor(
            Options.Create(new AgentOptions { CaptureNetwork = false }), pc.Firewall, NullLogger<NetworkMonitor>.Instance);
        monitor.Start();
        Assert.False(monitor.Capturing);
        Assert.DoesNotContain(pc.Rules, r => r.Rule.Contains("allow"));
    }
}
