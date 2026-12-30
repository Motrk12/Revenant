using System.Net;

namespace Revenant.Agent.Monitoring;

/// <summary>Which way a packet travels within its flow. Forward is the direction of the first
/// packet seen, exactly as CICFlowMeter defines it (the flow initiator is the "source").</summary>
public enum FlowDirection
{
    Forward,
    Backward,
}

/// <summary>One parsed packet, reduced to what the flow features need. Times are microseconds since
/// an arbitrary epoch (only differences matter), matching CICFlowMeter's units.</summary>
public readonly record struct PacketObservation(
    long TimestampMicros,
    int PayloadLength,   // L4 segment bytes (IP total length minus IP and transport headers)
    int HeaderLength,    // IP header + transport header bytes
    int WindowSize,      // TCP receive window (0 for UDP/ICMP)
    bool Syn,
    bool Fin,
    bool Rst,
    bool Psh,
    bool Urg,
    bool Ack,
    bool Cwr,
    bool Ece,
    int IcmpType = -1,
    int IcmpCode = -1);

/// <summary>The two endpoints and protocol that identify a flow, order-independent so both
/// directions map to the same flow.</summary>
public readonly record struct FlowKey(int Protocol, IPAddress A, ushort PortA, IPAddress B, ushort PortB)
{
    public bool Equals(FlowKey other) =>
        Protocol == other.Protocol
        && ((A.Equals(other.A) && PortA == other.PortA && B.Equals(other.B) && PortB == other.PortB)
            || (A.Equals(other.B) && PortA == other.PortB && B.Equals(other.A) && PortB == other.PortA));

    public override int GetHashCode()
    {
        // Symmetric: the hash must not depend on which endpoint is A.
        var h1 = HashCode.Combine(A, PortA);
        var h2 = HashCode.Combine(B, PortB);
        return HashCode.Combine(Protocol, h1 ^ h2);
    }
}

/// <summary>Running count/sum/sum-of-squares/min/max, so mean, sample std, min and max are available
/// without keeping every value — a DoS flow can carry millions of packets.</summary>
public struct Running()
{
    public long Count = 0;
    public double Sum = 0;
    private double _sumSq = 0;
    public double Min = double.NaN;
    public double Max = double.NaN;

    public void Add(double value)
    {
        Count++;
        Sum += value;
        _sumSq += value * value;
        if (double.IsNaN(Min) || value < Min) Min = value;
        if (double.IsNaN(Max) || value > Max) Max = value;
    }

    public readonly double Mean => Count > 0 ? Sum / Count : 0.0;

    /// <summary>Sample standard deviation (n-1), as commons-math — and so CICFlowMeter — reports it.</summary>
    public readonly double Std
    {
        get
        {
            if (Count < 2) return 0.0;
            var variance = (_sumSq - Sum * Sum / Count) / (Count - 1);
            return variance > 0 ? Math.Sqrt(variance) : 0.0;
        }
    }

    public readonly double MinOrZero => double.IsNaN(Min) ? 0.0 : Min;
    public readonly double MaxOrZero => double.IsNaN(Max) ? 0.0 : Max;
}

/// <summary>
/// Accumulates the packets of one flow into the quantities the CIC-IDS2017 feature set needs. Fed one
/// <see cref="PacketObservation"/> at a time by the capture loop; <see cref="FlowFeatureExtractor"/>
/// turns a finished flow into the 83-value vector the network model reads.
/// </summary>
public sealed class FlowState
{
    // CICFlowMeter thresholds, in microseconds.
    private const long ActivityTimeoutMicros = 5_000_000;  // a gap longer than this ends an active burst
    private const long BulkGapMicros = 1_000_000;          // packets this close count toward a bulk
    private const int BulkMinPackets = 4;                  // a bulk is at least this many packets

    public int Protocol { get; }
    public int DestinationPort { get; }
    public IPAddress ForwardSource { get; }   // who started the flow; the source IP the response blocks
    public string ForwardSourceIp => ForwardSource.ToString();

    public long FirstMicros { get; private set; }
    public long LastMicros { get; private set; }

    public long FwdPackets { get; private set; }
    public long BwdPackets { get; private set; }
    public long FwdPayloadBytes { get; private set; }
    public long BwdPayloadBytes { get; private set; }
    public long FwdHeaderBytes { get; private set; }
    public long BwdHeaderBytes { get; private set; }
    public long FwdActDataPkts { get; private set; }
    public int FwdInitWin { get; private set; } = -1;
    public int BwdInitWin { get; private set; } = -1;
    public int FwdMinSegment { get; private set; } = int.MaxValue;

    // Flag tallies.
    public long FwdPsh, BwdPsh, FwdUrg, BwdUrg, FwdRst, BwdRst;
    public long Fin, Syn, Rst, Psh, Ack, Urg, Cwr, Ece;
    public int IcmpType { get; private set; } = -1;
    public int IcmpCode { get; private set; } = -1;

    public Running FwdPktLen = new();
    public Running BwdPktLen = new();
    public Running AllPktLen = new();
    public Running FlowIat = new();
    public Running FwdIat = new();
    public Running BwdIat = new();
    public Running Active = new();
    public Running Idle = new();

    private long _lastAny = -1, _lastFwd = -1, _lastBwd = -1;
    private long _activeStart, _lastActive;

    // Subflows: a gap longer than a second starts a new subflow (CICFlowMeter's 1 s subflow timeout).
    private const long SubflowGapMicros = 1_000_000;
    public long SubflowCount { get; private set; } = 1;

    // Bulk state (forward and backward tracked the same way).
    private readonly Bulk _fwdBulk = new();
    private readonly Bulk _bwdBulk = new();
    public Bulk FwdBulk => _fwdBulk;
    public Bulk BwdBulk => _bwdBulk;

    public bool Finished { get; private set; }

    /// <summary>False when this is the rest of a TCP connection and its first packet is not in it.</summary>
    public bool BeginningSeen { get; }

    /// <summary>Between two programs on this PC, by its own address on the network. Both ends have one address.</summary>
    public bool ToItself { get; }

    /// <summary>A TCP connection both ends have sent something on.</summary>
    public bool Established => Protocol == 6 && FwdPackets > 0 && BwdPackets > 0;

    public FlowState(FlowKey key, PacketObservation first, FlowDirection firstDirection, IPAddress forwardSource, int destinationPort,
        bool beginningSeen = true)
    {
        BeginningSeen = beginningSeen;
        Protocol = key.Protocol;
        ToItself = key.A.Equals(key.B);
        DestinationPort = destinationPort;
        ForwardSource = forwardSource;
        FirstMicros = LastMicros = first.TimestampMicros;
        _activeStart = _lastActive = first.TimestampMicros;
        Add(first, firstDirection);
    }

    public double DurationMicros => Math.Max(0, LastMicros - FirstMicros);

    public void Add(PacketObservation p, FlowDirection direction)
    {
        LastMicros = p.TimestampMicros;
        AllPktLen.Add(p.PayloadLength);

        if (_lastAny >= 0)
        {
            var gap = p.TimestampMicros - _lastAny;
            FlowIat.Add(gap);
            if (gap > SubflowGapMicros) SubflowCount++;
        }
        _lastAny = p.TimestampMicros;

        // Active/idle: a gap past the activity timeout closes the current burst and opens an idle gap.
        if (p.TimestampMicros - _lastActive > ActivityTimeoutMicros)
        {
            Active.Add(_lastActive - _activeStart);
            Idle.Add(p.TimestampMicros - _lastActive);
            _activeStart = p.TimestampMicros;
        }
        _lastActive = p.TimestampMicros;

        if (direction == FlowDirection.Forward)
        {
            FwdPackets++;
            FwdPayloadBytes += p.PayloadLength;
            FwdHeaderBytes += p.HeaderLength;
            FwdPktLen.Add(p.PayloadLength);
            if (p.PayloadLength > 0) FwdActDataPkts++;
            if (p.HeaderLength < FwdMinSegment) FwdMinSegment = p.HeaderLength;
            if (FwdInitWin < 0) FwdInitWin = p.WindowSize;
            if (_lastFwd >= 0) FwdIat.Add(p.TimestampMicros - _lastFwd);
            _lastFwd = p.TimestampMicros;
            if (p.Psh) FwdPsh++;
            if (p.Urg) FwdUrg++;
            if (p.Rst) FwdRst++;
            _fwdBulk.Add(p.TimestampMicros, p.PayloadLength);
        }
        else
        {
            BwdPackets++;
            BwdPayloadBytes += p.PayloadLength;
            BwdHeaderBytes += p.HeaderLength;
            BwdPktLen.Add(p.PayloadLength);
            if (BwdInitWin < 0) BwdInitWin = p.WindowSize;
            if (_lastBwd >= 0) BwdIat.Add(p.TimestampMicros - _lastBwd);
            _lastBwd = p.TimestampMicros;
            if (p.Psh) BwdPsh++;
            if (p.Urg) BwdUrg++;
            if (p.Rst) BwdRst++;
            _bwdBulk.Add(p.TimestampMicros, p.PayloadLength);
        }

        if (p.Fin) Fin++;
        if (p.Syn) Syn++;
        if (p.Rst) Rst++;
        if (p.Psh) Psh++;
        if (p.Ack) Ack++;
        if (p.Urg) Urg++;
        if (p.Cwr) Cwr++;
        if (p.Ece) Ece++;
        if (p.IcmpType >= 0) { IcmpType = p.IcmpType; IcmpCode = p.IcmpCode; }

        // A TCP flow is done once both sides have closed (FIN) or anyone reset it.
        if (p.Rst || (Protocol == 6 && Fin >= 2)) Finished = true;
    }

    /// <summary>Close the final active burst so Active/Idle reflect the whole flow.</summary>
    public void Seal()
    {
        if (_lastActive > _activeStart) Active.Add(_lastActive - _activeStart);
        else if (Active.Count == 0) Active.Add(0);
        FwdBulk.Seal();
        BwdBulk.Seal();
    }

    /// <summary>CICFlowMeter bulk-transfer accounting for one direction.</summary>
    public sealed class Bulk
    {
        private long _lastTs = -1;
        private int _runPackets;
        private long _runBytes;
        private long _startTs;

        public long Bursts { get; private set; }
        public long Packets { get; private set; }
        public long Bytes { get; private set; }
        public long DurationMicros { get; private set; }

        public void Add(long ts, int payload)
        {
            if (payload == 0) { Reset(); return; }
            if (_lastTs >= 0 && ts - _lastTs > BulkGapMicros) Reset();
            if (_runPackets == 0) _startTs = ts;
            _runPackets++;
            _runBytes += payload;
            _lastTs = ts;
            if (_runPackets == BulkMinPackets)
            {
                Bursts++;
                Packets += _runPackets;
                Bytes += _runBytes;
                DurationMicros += _lastTs - _startTs;
            }
            else if (_runPackets > BulkMinPackets)
            {
                Packets++;
                Bytes += payload;
                DurationMicros += ts - _lastTs;
            }
        }

        private void Reset() { _runPackets = 0; _runBytes = 0; _lastTs = -1; }
        public void Seal() => Reset();

        public double BytesPerBulk => Bursts > 0 ? (double)Bytes / Bursts : 0.0;
        public double PacketsPerBulk => Bursts > 0 ? (double)Packets / Bursts : 0.0;
        public double BulkRate => DurationMicros > 0 ? Bytes / (DurationMicros / 1_000_000.0) : 0.0;
    }
}
