using System.Buffers.Binary;
using System.Net;
using Revenant.Agent.Monitoring;
using Xunit;

namespace Revenant.Agent.Tests;

/// <summary>Builds real IPv4 packet bytes so the parser, flow assembly and feature extraction are
/// tested on the wire format they will actually see.</summary>
internal static class Packet
{
    // TCP flag bits.
    public const byte Fin = 0x01, Syn = 0x02, Rst = 0x04, Psh = 0x08, Ack = 0x10, Urg = 0x20;

    public static byte[] Tcp(string src, int sport, string dst, int dport, byte flags,
        int window = 8192, int payload = 0)
    {
        var total = 20 + 20 + payload;
        var buf = new byte[total];
        WriteIp(buf, total, protocol: 6, src, dst);
        var t = buf.AsSpan(20);
        BinaryPrimitives.WriteUInt16BigEndian(t, (ushort)sport);
        BinaryPrimitives.WriteUInt16BigEndian(t[2..], (ushort)dport);
        t[12] = 0x50;          // data offset 5 words = 20 bytes, no options
        t[13] = flags;
        BinaryPrimitives.WriteUInt16BigEndian(t[14..], (ushort)window);
        return buf;
    }

    public static byte[] Udp(string src, int sport, string dst, int dport, int payload = 0)
    {
        var total = 20 + 8 + payload;
        var buf = new byte[total];
        WriteIp(buf, total, protocol: 17, src, dst);
        var t = buf.AsSpan(20);
        BinaryPrimitives.WriteUInt16BigEndian(t, (ushort)sport);
        BinaryPrimitives.WriteUInt16BigEndian(t[2..], (ushort)dport);
        return buf;
    }

    private static void WriteIp(Span<byte> buf, int total, byte protocol, string src, string dst)
    {
        buf[0] = 0x45;         // IPv4, 20-byte header
        BinaryPrimitives.WriteUInt16BigEndian(buf[2..], (ushort)total);
        buf[8] = 64;           // TTL
        buf[9] = protocol;
        IPAddress.Parse(src).GetAddressBytes().CopyTo(buf[12..]);
        IPAddress.Parse(dst).GetAddressBytes().CopyTo(buf[16..]);
    }
}

public class PacketParserTests
{
    [Fact]
    public void ParsesATcpSynWithPortsFlagsAndHeaderLength()
    {
        var bytes = Packet.Tcp("10.0.0.66", 44321, "192.168.1.4", 80, Packet.Syn, window: 1024, payload: 0);
        Assert.True(PacketParser.TryParse(bytes, 1000, out var p));

        Assert.Equal(6, p.Key.Protocol);
        Assert.Equal("10.0.0.66", p.SourceIp.ToString());
        Assert.Equal(44321, p.SourcePort);
        Assert.Equal(80, p.DestinationPort);
        Assert.True(p.Observation.Syn);
        Assert.False(p.Observation.Ack);
        Assert.Equal(0, p.Observation.PayloadLength);
        Assert.Equal(40, p.Observation.HeaderLength);  // 20 IP + 20 TCP
        Assert.Equal(1024, p.Observation.WindowSize);
    }

    [Fact]
    public void ParsesUdpPayloadLength()
    {
        var bytes = Packet.Udp("192.168.1.4", 5353, "224.0.0.251", 5353, payload: 30);
        Assert.True(PacketParser.TryParse(bytes, 0, out var p));
        Assert.Equal(17, p.Key.Protocol);
        Assert.Equal(30, p.Observation.PayloadLength);
        Assert.Equal(28, p.Observation.HeaderLength); // 20 IP + 8 UDP
    }

    [Fact]
    public void RejectsTooShortAndNonIpv4()
    {
        Assert.False(PacketParser.TryParse(new byte[5], 0, out _));
        var v6 = new byte[40];
        v6[0] = 0x60; // version 6
        Assert.False(PacketParser.TryParse(v6, 0, out _));
    }
}

public class FlowKeyTests
{
    [Fact]
    public void BothDirectionsAreTheSameFlow()
    {
        var a = new FlowKey(6, IPAddress.Parse("10.0.0.66"), 5000, IPAddress.Parse("192.168.1.4"), 80);
        var b = new FlowKey(6, IPAddress.Parse("192.168.1.4"), 80, IPAddress.Parse("10.0.0.66"), 5000);
        Assert.Equal(a, b);
        Assert.Equal(a.GetHashCode(), b.GetHashCode());
    }

    [Fact]
    public void DifferentPortsOrProtocolsAreDifferentFlows()
    {
        var a = new FlowKey(6, IPAddress.Parse("10.0.0.66"), 5000, IPAddress.Parse("192.168.1.4"), 80);
        var c = new FlowKey(6, IPAddress.Parse("10.0.0.66"), 5001, IPAddress.Parse("192.168.1.4"), 80);
        var u = new FlowKey(17, IPAddress.Parse("10.0.0.66"), 5000, IPAddress.Parse("192.168.1.4"), 80);
        Assert.NotEqual(a, c);
        Assert.NotEqual(a, u);
    }
}

/// <summary>Which traffic the sensor skips as the agent's own. The case that went wrong on 18 Dec:
/// the management server on the same PC, so its address is this PC's own.</summary>
public class ControlChannelTests
{
    private static readonly IReadOnlySet<(IPAddress, int)> ServerHere =
        NetworkMonitor.ControlChannel("https://192.168.1.6:8443", "https://192.168.1.6:8100/");

    private static FlowKey Key(byte[] bytes)
    {
        Assert.True(PacketParser.TryParse(bytes, 0, out var p));
        return p.Key;
    }

    [Fact]
    public void AnAttackOnThisPcIsWatchedWhenTheServerRunsOnIt()
    {
        // A scan or flood from another device, aimed at this PC (192.168.1.6) on ordinary ports.
        Assert.False(NetworkMonitor.IsControlChannel(Key(Packet.Tcp("192.168.1.50", 51515, "192.168.1.6", 445, Packet.Syn)), ServerHere));
        Assert.False(NetworkMonitor.IsControlChannel(Key(Packet.Tcp("192.168.1.6", 445, "192.168.1.50", 51515, Packet.Rst)), ServerHere));
        Assert.False(NetworkMonitor.IsControlChannel(Key(Packet.Udp("192.168.1.50", 40000, "192.168.1.6", 53)), ServerHere));
        // Its console port is not the agent's channel either.
        Assert.False(NetworkMonitor.IsControlChannel(Key(Packet.Tcp("192.168.1.50", 51516, "192.168.1.6", 8000, Packet.Syn)), ServerHere));
    }

    [Fact]
    public void TheAgentsOwnConnectionsAreSkippedInBothDirections()
    {
        Assert.True(NetworkMonitor.IsControlChannel(Key(Packet.Tcp("192.168.1.6", 50000, "192.168.1.6", 8443, Packet.Syn)), ServerHere));
        Assert.True(NetworkMonitor.IsControlChannel(Key(Packet.Tcp("192.168.1.6", 8100, "192.168.1.6", 50001, Packet.Ack)), ServerHere));

        // Two machines: the PC at .20 reporting to the server at .6.
        Assert.True(NetworkMonitor.IsControlChannel(Key(Packet.Tcp("192.168.1.20", 50002, "192.168.1.6", 8443, Packet.Syn)), ServerHere));
        Assert.True(NetworkMonitor.IsControlChannel(Key(Packet.Tcp("192.168.1.6", 8100, "192.168.1.20", 50003, Packet.Ack)), ServerHere));
    }

    [Fact]
    public void DiscoveryQuestionsAndAnswersAreSkippedButOnlyOverUdp()
    {
        Assert.True(NetworkMonitor.IsControlChannel(Key(Packet.Udp("192.168.1.20", 60000, "255.255.255.255", 8444)), ServerHere));
        Assert.True(NetworkMonitor.IsControlChannel(Key(Packet.Udp("192.168.1.6", 8444, "192.168.1.20", 60000)), ServerHere));
        Assert.False(NetworkMonitor.IsControlChannel(Key(Packet.Tcp("192.168.1.50", 51517, "192.168.1.6", 8444, Packet.Syn)), ServerHere));
    }

    [Fact]
    public void TheSkippedEndsFollowTheServerToItsNewAddress()
    {
        var moved = NetworkMonitor.ControlChannel("https://192.168.1.9:8443", "https://192.168.1.9:8100");
        Assert.True(NetworkMonitor.IsControlChannel(Key(Packet.Tcp("192.168.1.6", 50004, "192.168.1.9", 8443, Packet.Syn)), moved));
        // The old address is an ordinary host again.
        Assert.False(NetworkMonitor.IsControlChannel(Key(Packet.Tcp("192.168.1.20", 50005, "192.168.1.6", 8443, Packet.Syn)), moved));
    }

    [Fact]
    public void AUrlNamingAHostAddsNothing()
    {
        Assert.Empty(NetworkMonitor.ControlChannel("https://localhost:8443", "not a url"));
    }
}

public class FlowFeatureExtractorTests
{
    private static readonly FlowFeatureExtractor Extractor = new();

    private static FlowState BuildFlow()
    {
        // An inbound connection to this PC's port 80: SYN in, SYN/ACK back, then a 100-byte request.
        PacketParser.TryParse(Packet.Tcp("10.0.0.66", 5000, "192.168.1.4", 80, Packet.Syn), 0, out var p1);
        var flow = new FlowState(p1.Key, p1.Observation, FlowDirection.Forward, p1.SourceIp, p1.DestinationPort);

        PacketParser.TryParse(Packet.Tcp("192.168.1.4", 80, "10.0.0.66", 5000, (byte)(Packet.Syn | Packet.Ack)), 1000, out var p2);
        flow.Add(p2.Observation, FlowDirection.Backward);

        PacketParser.TryParse(Packet.Tcp("10.0.0.66", 5000, "192.168.1.4", 80, (byte)(Packet.Psh | Packet.Ack), payload: 100), 3000, out var p3);
        flow.Add(p3.Observation, FlowDirection.Forward);
        return flow;
    }

    [Fact]
    public void ProducesExactlyEightyThreeFiniteFeatures()
    {
        var v = Extractor.Extract(BuildFlow());
        Assert.Equal(83, v.Length);
        Assert.All(v, x => Assert.True(double.IsFinite(x), "every feature must be finite"));
    }

    [Fact]
    public void CoreCountsMatchTheFlow()
    {
        var v = Extractor.Extract(BuildFlow());
        Assert.Equal(80, v[0]);        // Dst Port
        Assert.Equal(6, v[1]);         // Protocol (TCP)
        Assert.Equal(3000, v[2]);      // Flow Duration (microseconds, first->last)
        Assert.Equal(2, v[3]);         // Total Fwd Packet (the two from 10.0.0.66)
        Assert.Equal(1, v[4]);         // Total Bwd packets
        Assert.Equal(100, v[5]);       // Total Length of Fwd Packet (payload bytes)
        Assert.Equal(0, v[6]);         // Total Length of Bwd Packet
    }

    [Fact]
    public void FlagsAreTalliedAcrossBothDirections()
    {
        var v = Extractor.Extract(BuildFlow());
        Assert.Equal(2, v[47]);        // SYN Flag Count: the inbound SYN and the SYN/ACK
        Assert.Equal(1, v[49]);        // PSH Flag Count: the one PSH/ACK request
        Assert.Equal(2, v[50]);        // ACK Flag Count: the SYN/ACK and the PSH/ACK
        Assert.Equal(1, v[31]);        // Fwd PSH Flags: the request is forward
        Assert.Equal(0, v[32]);        // Bwd PSH Flags
    }

    [Fact]
    public void AZeroDurationFlowUsesTheMinusOneSentinelForRates()
    {
        PacketParser.TryParse(Packet.Tcp("10.0.0.66", 5000, "192.168.1.4", 80, Packet.Syn), 7, out var p);
        var flow = new FlowState(p.Key, p.Observation, FlowDirection.Forward, p.SourceIp, p.DestinationPort);
        var v = Extractor.Extract(flow);

        Assert.Equal(0, v[2]);         // Flow Duration
        Assert.Equal(-1.0, v[15]);     // Flow Bytes/s  (1/0 -> inf -> -1 sentinel)
        Assert.Equal(-1.0, v[16]);     // Flow Packets/s
        Assert.True(double.IsFinite(v[45])); // variance still finite
    }
}

public class FlowTableTests
{
    private static ParsedPacket P(string src, int sp, string dst, int dp, byte flags, long ts, int payload = 0)
    {
        PacketParser.TryParse(Packet.Tcp(src, sp, dst, dp, flags, payload: payload), ts, out var p);
        return p;
    }

    [Fact]
    public void ForwardDirectionIsFixedByTheFirstPacket()
    {
        var table = new FlowTable();
        Assert.Null(table.Offer(P("10.0.0.66", 5000, "192.168.1.4", 80, Packet.Syn, 0)));
        Assert.Null(table.Offer(P("192.168.1.4", 80, "10.0.0.66", 5000, Packet.Ack, 1000)));
        var finished = table.Offer(P("10.0.0.66", 5000, "192.168.1.4", 80, Packet.Rst, 2000));

        Assert.NotNull(finished);
        Assert.Equal("10.0.0.66", finished!.ForwardSourceIp);  // the initiator
        Assert.Equal(2, finished.FwdPackets);                  // SYN + RST from 10.0.0.66
        Assert.Equal(1, finished.BwdPackets);                  // the ACK back
    }

    [Fact]
    public void AResetEndsTheFlowImmediately()
    {
        var table = new FlowTable();
        table.Offer(P("10.0.0.66", 5000, "192.168.1.4", 80, Packet.Syn, 0));
        Assert.NotNull(table.Offer(P("10.0.0.66", 5000, "192.168.1.4", 80, Packet.Rst, 500)));
        Assert.Equal(0, table.ActiveCount);
    }

    [Fact]
    public void AnIdleFlowIsExpired()
    {
        var table = new FlowTable(idleTimeout: TimeSpan.FromSeconds(15));
        table.Offer(P("10.0.0.66", 5000, "192.168.1.4", 80, Packet.Syn, 0));
        Assert.Empty(table.Expired(1_000_000));                       // 1 s later: still active
        var expired = table.Expired(20_000_000);                      // 20 s later: gone
        Assert.Single(expired);
        Assert.Equal(0, table.ActiveCount);
    }

    [Fact]
    public void PortScanOpensManyShortFlows()
    {
        // One source hitting 50 ports: 50 separate flows, each a lone SYN — the portscan shape.
        var table = new FlowTable();
        for (var port = 1; port <= 50; port++)
        {
            table.Offer(P("10.0.0.66", 40000 + port, "192.168.1.4", port, Packet.Syn, port * 10));
        }

        Assert.Equal(50, table.ActiveCount);
        Assert.Equal(50, table.Expired(60_000_000).Count);
    }
}

/// <summary>What the sensor does not report. On 19 December 2026 a laptop in normal use sent 992 flows
/// in 38 minutes, and the network model called a third of them a port scan: single packets left over
/// from closed connections, and devices announcing themselves.</summary>
public class NoiseTests
{
    private const string Pc = "192.168.1.4", Web = "142.250.1.1", Neighbour = "192.168.1.50";
    private const byte SynAck = Packet.Syn | Packet.Ack, FinAck = Packet.Fin | Packet.Ack, RstAck = Packet.Rst | Packet.Ack;
    private const long Second = 1_000_000;

    private static readonly HashSet<IPAddress> Ours = [IPAddress.Parse(Pc)];

    private static FlowTable Table() => new(isOurs: Ours.Contains);

    private static ParsedPacket Tcp(string from, int fromPort, string to, int toPort, byte flags, double seconds)
    {
        Assert.True(PacketParser.TryParse(Packet.Tcp(from, fromPort, to, toPort, flags), (long)(seconds * Second), out var p));
        return p;
    }

    private static ParsedPacket Udp(string from, int fromPort, string to, int toPort, double seconds)
    {
        Assert.True(PacketParser.TryParse(Packet.Udp(from, fromPort, to, toPort, 50), (long)(seconds * Second), out var p));
        return p;
    }

    private static void Connect(FlowTable table, string client, string server, int serverPort, double at = 0)
    {
        Assert.Null(table.Offer(Tcp(client, 50000, server, serverPort, Packet.Syn, at)));
        Assert.Null(table.Offer(Tcp(server, serverPort, client, 50000, SynAck, at + 0.01)));
        Assert.Null(table.Offer(Tcp(client, 50000, server, serverPort, Packet.Ack, at + 0.02)));
    }

    [Fact]
    public void TheLastPacketsOfAClosedConnectionAreNoNewFlow()
    {
        var table = Table();
        Connect(table, Pc, Web, 443);
        Assert.Null(table.Offer(Tcp(Web, 443, Pc, 50000, FinAck, 1)));
        Assert.NotNull(table.Offer(Tcp(Pc, 50000, Web, 443, FinAck, 1.1)));

        Assert.Null(table.Offer(Tcp(Web, 443, Pc, 50000, Packet.Ack, 1.2)));  // ends every connection
        Assert.Null(table.Offer(Tcp(Pc, 50000, Web, 443, RstAck, 30)));       // some send this as well
        Assert.Equal(0, table.ActiveCount);
    }

    [Fact]
    public void TheSamePortsCanBeUsedForANewConnection()
    {
        var table = Table();
        Connect(table, Pc, Web, 443);
        Assert.NotNull(table.Offer(Tcp(Web, 443, Pc, 50000, RstAck, 1)));

        Connect(table, Pc, Web, 443, at: 5);
        var flow = table.Offer(Tcp(Pc, 50000, Web, 443, RstAck, 6));
        Assert.True(flow!.BeginningSeen);
        Assert.Equal(4, flow.FwdPackets + flow.BwdPackets);
    }

    [Fact]
    public void AConnectionThisPcOpenedMayBeSilentUntilTheHardCap()
    {
        var table = Table();
        Connect(table, Pc, Web, 443);
        Assert.Empty(table.Expired(100 * Second));
        Assert.Null(table.Offer(Tcp(Pc, 50000, Web, 443, Packet.Ack, 110)));
        Assert.Equal(4, Assert.Single(table.Expired(121 * Second)).AllPktLen.Count);
    }

    [Fact]
    public void AnAttackersConnectionIsReportedAsSoonAsBefore()
    {
        var table = Table();
        Connect(table, Neighbour, Pc, 8000);
        Assert.Single(table.Expired(16 * Second));

        table.Offer(Tcp(Neighbour, 50001, Pc, 8000, Packet.Syn, 20)); // half open: a SYN flood
        table.Offer(Tcp(Pc, 50002, Web, 443, Packet.Syn, 20));        // and nobody answers this PC
        Assert.Equal(2, table.Expired(36 * Second).Count);
    }

    [Theory]
    [InlineData(Pc, Web, 443, false)]          // the server's next push on a connection this PC opened
    [InlineData(Neighbour, Pc, 445, true)]     // what an attacker still sends to a service counts
    public void WhatFollowsACutBelongsToTheSideThatBegan(string client, string server, int port, bool reported)
    {
        var table = Table();
        Connect(table, client, server, port);
        var first = Assert.Single(table.Expired(121 * Second));
        Assert.True(NetworkMonitor.SaysSomething(first, Ours));

        table.Offer(Tcp(server, port, client, 50000, Packet.Psh | Packet.Ack, 300));
        var rest = Assert.Single(table.Expired(500 * Second));
        Assert.False(rest.BeginningSeen);
        Assert.Equal(client, rest.ForwardSourceIp);
        Assert.Equal(port, rest.DestinationPort);
        Assert.Equal((0, 1), (rest.FwdPackets, rest.BwdPackets));
        Assert.Equal(reported, NetworkMonitor.SaysSomething(rest, Ours));
        Assert.All(new FlowFeatureExtractor().Extract(rest), x => Assert.True(double.IsFinite(x)));
    }

    [Fact]
    public void ALateUdpAnswerIsNoVisitFromOutside()
    {
        var table = Table();
        table.Offer(Udp(Pc, 50000, Web, 443, 0));
        Assert.Single(table.Expired(16 * Second));
        table.Offer(Udp(Web, 443, Pc, 50000, 60));
        Assert.Equal(Pc, Assert.Single(table.Expired(80 * Second)).ForwardSourceIp);

        table.Offer(Udp(Web, 443, Pc, 50000, 4000)); // more than an hour later it is one
        Assert.Equal(Web, Assert.Single(table.Expired(4020 * Second)).ForwardSourceIp);
    }

    [Theory]
    [InlineData(Packet.Syn, true)]
    [InlineData(Packet.Fin, true)]                              // stealth scans: no connection has such a packet
    [InlineData(0, true)]
    [InlineData(Packet.Fin | Packet.Psh | Packet.Urg, true)]
    [InlineData(SynAck, false)]                                 // the capture began in between
    [InlineData(Packet.Ack, false)]
    [InlineData(FinAck, false)]
    [InlineData(Packet.Rst, false)]
    public void OnlyTheBeginningOfAConnectionBeginsOne(byte flags, bool begins) =>
        Assert.Equal(begins, Tcp(Neighbour, 50000, Pc, 445, flags, 0).Begins);

    [Fact]
    public void ConnectionsThatWereOpenBeforeTheAgentStartedAreNotReported()
    {
        var table = Table();
        table.Offer(Tcp(Pc, 50000, Web, 443, Packet.Ack, 0));
        table.Offer(Tcp(Web, 443, Pc, 50001, Packet.Ack, 0));
        var flows = table.Expired(16 * Second);
        Assert.Equal(2, flows.Count);
        Assert.DoesNotContain(flows, f => NetworkMonitor.SaysSomething(f, Ours));
    }

    [Theory]
    [InlineData("224.0.0.251", true)]      // mDNS
    [InlineData("239.255.255.250", true)]  // UPnP
    [InlineData("255.255.255.255", true)]  // DHCP
    [InlineData("192.168.1.255", true)]    // NetBIOS
    [InlineData(Pc, false)]
    [InlineData(Web, false)]
    [InlineData("240.0.0.1", false)]
    public void PacketsForEverybodyAreLeftOut(string destination, bool everybody)
    {
        var broadcast = NetworkMonitor.BroadcastOf(IPAddress.Parse(Pc), IPAddress.Parse("255.255.255.0"));
        Assert.Equal("192.168.1.255", broadcast.ToString());
        Assert.Equal(everybody, NetworkMonitor.IsForEverybody(IPAddress.Parse(destination), new HashSet<IPAddress> { broadcast }));
    }

    [Fact]
    public void ANetworkWithOtherBordersHasAnotherBroadcastAddress() =>
        Assert.Equal("10.0.3.255", NetworkMonitor.BroadcastOf(IPAddress.Parse("10.0.1.7"), IPAddress.Parse("255.255.252.0")).ToString());
}
