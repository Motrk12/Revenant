namespace Revenant.Agent.Monitoring;

/// <summary>Raw per-flow counters the agent collects from captured traffic (ETW/pcap).</summary>
public sealed record NetworkFlow(
    string SourceIp,
    string DestinationIp,
    int SourcePort,
    int DestinationPort,
    int Protocol,
    double DurationSeconds,
    long ForwardPackets,
    long BackwardPackets,
    long ForwardBytes,
    long BackwardBytes,
    long SynCount = 0);

/// <summary>Derived per-flow statistics (the core of the CIC-IDS2017 flow feature set).</summary>
public sealed record NetworkFlowFeatures(
    double FlowDuration,
    double FlowBytesPerSecond,
    double FlowPacketsPerSecond,
    double ForwardBackwardPacketRatio,
    double DownUpByteRatio,
    double AveragePacketSize,
    long SynCount);
