namespace Revenant.Agent.Monitoring;

/// <summary>
/// Computes per-flow statistics from raw flow counters. These are the core quantities of the
/// CIC-IDS2017 flow feature set the network model was trained on; the flow-fixture replayer feeds the
/// model the full corrected feature vector, while this extractor covers the live-capture path.
/// Pure and deterministic, so it is unit-tested directly.
/// </summary>
public sealed class FlowFeatureExtractor
{
    public NetworkFlowFeatures Extract(NetworkFlow flow)
    {
        double duration = Math.Max(flow.DurationSeconds, 0.0);
        long totalPackets = flow.ForwardPackets + flow.BackwardPackets;
        long totalBytes = flow.ForwardBytes + flow.BackwardBytes;

        double perSecond = duration > 0 ? 1.0 / duration : 0.0;
        double bytesPerSecond = totalBytes * perSecond;
        double packetsPerSecond = totalPackets * perSecond;

        double fwdBwdRatio = flow.BackwardPackets > 0
            ? (double)flow.ForwardPackets / flow.BackwardPackets
            : flow.ForwardPackets;
        double downUpRatio = flow.ForwardBytes > 0
            ? (double)flow.BackwardBytes / flow.ForwardBytes
            : flow.BackwardBytes;
        double avgPacketSize = totalPackets > 0 ? (double)totalBytes / totalPackets : 0.0;

        return new NetworkFlowFeatures(
            FlowDuration: duration,
            FlowBytesPerSecond: bytesPerSecond,
            FlowPacketsPerSecond: packetsPerSecond,
            ForwardBackwardPacketRatio: fwdBwdRatio,
            DownUpByteRatio: downUpRatio,
            AveragePacketSize: avgPacketSize,
            SynCount: flow.SynCount);
    }
}
