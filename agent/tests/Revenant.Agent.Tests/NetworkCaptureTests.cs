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
