using System.Net;
using Revenant.Agent.Monitoring;
using Xunit;

namespace Revenant.Agent.Tests;

/// <summary>An attack tool started on the protected PC and aimed at the PC's own address. On 30 December 2026 one ran
/// for minutes and nothing was reported: both ends have the same address, so everything counted as sent and nothing
/// as received, and the server leaves out half a connection.</summary>
public class SelfAttackTests
{
    private const string Pc = "192.168.1.4", Neighbour = "192.168.1.50", Web = "142.250.1.1";
    private const byte SynAck = Packet.Syn | Packet.Ack, FinAck = Packet.Fin | Packet.Ack, RstAck = Packet.Rst | Packet.Ack;
    private const long Second = 1_000_000;

    // Where the server reads a flow (backend, services/network_rule.py).
    private const int Forward = 3, Backward = 4, SynFlags = 47, RstFlags = 48, AckFlags = 50;

    private static readonly HashSet<IPAddress> Ours = [IPAddress.Parse(Pc)];

    private static FlowTable Table() => new(isOurs: Ours.Contains);

    private static FlowState? Offer(FlowTable table, string from, int fromPort, string to, int toPort, byte flags, double at = 0)
    {
        Assert.True(PacketParser.TryParse(Packet.Tcp(from, fromPort, to, toPort, flags), (long)(at * Second), out var p));
        return table.Offer(p);
    }

    [Fact]
    public void ARequestToItselfHasTwoSides()
    {
        var table = Table();
        Offer(table, Pc, 50000, Pc, 8080, Packet.Syn);
        Offer(table, Pc, 8080, Pc, 50000, SynAck);
        Offer(table, Pc, 50000, Pc, 8080, Packet.Ack);
        Offer(table, Pc, 50000, Pc, 8080, Packet.Psh | Packet.Ack);
        Offer(table, Pc, 8080, Pc, 50000, Packet.Psh | Packet.Ack);
        Offer(table, Pc, 8080, Pc, 50000, FinAck);
        var flow = Offer(table, Pc, 50000, Pc, 8080, FinAck);

        Assert.Equal((4, 3, 8080), (flow!.FwdPackets, flow.BwdPackets, flow.DestinationPort));
        Assert.True(NetworkMonitor.SaysSomething(flow, Ours));
        var values = new FlowFeatureExtractor().Extract(flow);
        Assert.Equal((8080d, 4d, 3d, 2d, 6d),
            (values[0], values[Forward], values[Backward], values[SynFlags], values[AckFlags]));
    }

    [Fact]
    public void AClosedPortOfItsOwnAnswersToo()
    {
        var table = Table();
        Offer(table, Pc, 50000, Pc, 8081, Packet.Syn);
        var values = new FlowFeatureExtractor().Extract(Offer(table, Pc, 8081, Pc, 50000, RstAck)!);
        Assert.Equal((8081d, 1d, 1d, 1d), (values[0], values[Forward], values[Backward], values[RstFlags]));
    }

    [Theory]
    [InlineData(Pc, Pc, "127.0.0.1")]
    [InlineData(Neighbour, Pc, Neighbour)]
    [InlineData(Pc, Web, null)]
    public void TheServerIsToldWhoseAttackItIs(string from, string to, string? source)
    {
        var table = Table();
        Offer(table, from, 50000, to, 8080, Packet.Syn);
        Assert.Equal(source, NetworkMonitor.SourceOf(Assert.Single(table.Expired(16 * Second)), Ours));
    }

    [Fact]
    public void AConnectionToItselfThatIsHeldOpenIsReportedAsSoonAsOneFromOutside()
    {
        var table = Table();
        Offer(table, Pc, 50000, Pc, 8080, Packet.Syn);
        Offer(table, Pc, 8080, Pc, 50000, SynAck);
        Offer(table, Pc, 50000, Pc, 8080, Packet.Ack);
        Assert.Single(table.Expired(16 * Second));

        // What follows is the same conversation, and the answer is still the answer.
        Offer(table, Pc, 8080, Pc, 50000, Packet.Psh | Packet.Ack, at: 20);
        var rest = Assert.Single(table.Expired(36 * Second));
        Assert.Equal((0, 1, 8080), (rest.FwdPackets, rest.BwdPackets, rest.DestinationPort));
        Assert.False(NetworkMonitor.SaysSomething(rest, Ours));
    }

    [Fact]
    public void ItDoesNotShowThatTheFirewallLetsAnythingIn()
    {
        var check = new IncomingCheck();
        for (var i = 0; i < IncomingCheck.Enough; i++)
        {
            var half = Table();
            Offer(half, Pc, 50000, Web, 443, Packet.Syn);
            Offer(half, Pc, 50000, Web, 443, Packet.Ack);
            check.Add(Assert.Single(half.Expired(200 * Second)));
        }

        var own = Table();
        Offer(own, Pc, 50000, Pc, 8080, Packet.Syn);
        var refused = Offer(own, Pc, 8080, Pc, 50000, RstAck)!;
        Assert.True(refused.Established);
        check.Add(refused);
        Assert.True(check.Hidden);
    }
}
