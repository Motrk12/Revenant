using System.Buffers.Binary;
using System.Net;

namespace Revenant.Agent.Monitoring;

/// <summary>One packet parsed from the wire: the flow it belongs to, the measurement the flow needs,
/// and who sent it (so the flow can fix its forward direction from the first packet).</summary>
public readonly record struct ParsedPacket(
    FlowKey Key, PacketObservation Observation, IPAddress SourceIp, int SourcePort, int DestinationPort)
{
    public IPAddress DestinationIp => Key.B; // Build puts the sender first

    /// <summary>From one program on this PC to another, by the PC's own address on the network.</summary>
    public bool ToItself => Key.A.Equals(Key.B);

    /// <summary>False for a packet from the middle or the end of a TCP connection. All of those
    /// acknowledge something or reset it; a probe that does neither is all there is.</summary>
    public bool Begins => Key.Protocol != 6 || (!Observation.Ack && !Observation.Rst);
}

/// <summary>
/// Parses a raw IPv4 packet (as delivered by a receive-all socket, starting at the IP header) into a
/// <see cref="ParsedPacket"/>. TCP, UDP and ICMP only — the three protocols the model's dataset
/// covers; anything else is skipped. Pure and bounds-checked, so a malformed packet is dropped, never
/// a crash.
/// </summary>
public static class PacketParser
{
    public static bool TryParse(ReadOnlySpan<byte> data, long timestampMicros, out ParsedPacket packet)
    {
        packet = default;
        if (data.Length < 20) return false;

        var version = data[0] >> 4;
        if (version != 4) return false;                  // IPv4 only
        var ihl = (data[0] & 0x0F) * 4;
        if (ihl < 20 || data.Length < ihl) return false;

        int totalLength = BinaryPrimitives.ReadUInt16BigEndian(data[2..]);
        if (totalLength < ihl) totalLength = data.Length; // some stacks hand us the captured length
        var protocol = data[9];
        var src = new IPAddress(data.Slice(12, 4).ToArray());
        var dst = new IPAddress(data.Slice(16, 4).ToArray());
        var transport = data[ihl..];

        return protocol switch
        {
            6 => TryTcp(transport, ihl, totalLength, src, dst, timestampMicros, out packet),
            17 => TryUdp(transport, ihl, totalLength, src, dst, timestampMicros, out packet),
            1 => TryIcmp(transport, ihl, totalLength, src, dst, timestampMicros, out packet),
            _ => false,
        };
    }

    private static bool TryTcp(ReadOnlySpan<byte> t, int ipHeader, int totalLength,
        IPAddress src, IPAddress dst, long ts, out ParsedPacket packet)
    {
        packet = default;
        if (t.Length < 20) return false;
        var srcPort = BinaryPrimitives.ReadUInt16BigEndian(t);
        var dstPort = BinaryPrimitives.ReadUInt16BigEndian(t[2..]);
        var tcpHeader = (t[12] >> 4) * 4;
        if (tcpHeader < 20) return false;
        var flags = t[13];
        int window = BinaryPrimitives.ReadUInt16BigEndian(t[14..]);
        var payload = Math.Max(0, totalLength - ipHeader - tcpHeader);

        var obs = new PacketObservation(
            ts, payload, ipHeader + tcpHeader, window,
            Syn: (flags & 0x02) != 0, Fin: (flags & 0x01) != 0, Rst: (flags & 0x04) != 0,
            Psh: (flags & 0x08) != 0, Urg: (flags & 0x20) != 0, Ack: (flags & 0x10) != 0,
            Cwr: (flags & 0x80) != 0, Ece: (flags & 0x40) != 0);
        packet = Build(6, src, srcPort, dst, dstPort, obs);
        return true;
    }

    private static bool TryUdp(ReadOnlySpan<byte> t, int ipHeader, int totalLength,
        IPAddress src, IPAddress dst, long ts, out ParsedPacket packet)
    {
        packet = default;
        if (t.Length < 8) return false;
        var srcPort = BinaryPrimitives.ReadUInt16BigEndian(t);
        var dstPort = BinaryPrimitives.ReadUInt16BigEndian(t[2..]);
        var payload = Math.Max(0, totalLength - ipHeader - 8);
        var obs = new PacketObservation(ts, payload, ipHeader + 8, 0,
            false, false, false, false, false, false, false, false);
        packet = Build(17, src, srcPort, dst, dstPort, obs);
        return true;
    }

    private static bool TryIcmp(ReadOnlySpan<byte> t, int ipHeader, int totalLength,
        IPAddress src, IPAddress dst, long ts, out ParsedPacket packet)
    {
        packet = default;
        if (t.Length < 4) return false;
        var payload = Math.Max(0, totalLength - ipHeader - 8);
        var obs = new PacketObservation(ts, payload, ipHeader + 8, 0,
            false, false, false, false, false, false, false, false,
            IcmpType: t[0], IcmpCode: t[1]);
        packet = Build(1, src, 0, dst, 0, obs);
        return true;
    }

    private static ParsedPacket Build(int protocol, IPAddress src, int srcPort, IPAddress dst, int dstPort,
        PacketObservation obs) =>
        new(new FlowKey(protocol, src, (ushort)srcPort, dst, (ushort)dstPort), obs, src, srcPort, dstPort);
}
