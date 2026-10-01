using Revenant.Agent.Monitoring;
using Xunit;

namespace Revenant.Agent.Tests;

public class FlowFeatureExtractorTests
{
    private readonly FlowFeatureExtractor _extractor = new();

    [Fact]
    public void ComputesRatesAndRatios()
    {
        var flow = new NetworkFlow(
            SourceIp: "10.0.0.5", DestinationIp: "10.0.0.1",
            SourcePort: 44321, DestinationPort: 80, Protocol: 6,
            DurationSeconds: 2.0,
            ForwardPackets: 10, BackwardPackets: 5,
            ForwardBytes: 1000, BackwardBytes: 500);

        var f = _extractor.Extract(flow);

        Assert.Equal(750.0, f.FlowBytesPerSecond, 3);   // 1500 bytes / 2s
        Assert.Equal(7.5, f.FlowPacketsPerSecond, 3);   // 15 packets / 2s
        Assert.Equal(2.0, f.ForwardBackwardPacketRatio, 3);
        Assert.Equal(0.5, f.DownUpByteRatio, 3);        // 500 / 1000
        Assert.Equal(100.0, f.AveragePacketSize, 3);    // 1500 / 15
    }

    [Fact]
    public void PortScanShapedFlowHasManySynLowBytes()
    {
        // A port scan: many short SYN-only flows, tiny byte counts, no backward traffic.
        var flow = new NetworkFlow(
            SourceIp: "10.0.0.9", DestinationIp: "10.0.0.1",
            SourcePort: 50000, DestinationPort: 23, Protocol: 6,
            DurationSeconds: 0.001,
            ForwardPackets: 1, BackwardPackets: 0,
            ForwardBytes: 40, BackwardBytes: 0, SynCount: 1);

        var f = _extractor.Extract(flow);

        Assert.Equal(1, f.SynCount);
        Assert.Equal(0.0, f.DownUpByteRatio, 3);        // no bytes came back
        Assert.True(f.FlowPacketsPerSecond > 0);
    }

    [Fact]
    public void ZeroDurationDoesNotDivideByZero()
    {
        var flow = new NetworkFlow("a", "b", 1, 2, 6, 0.0, 1, 0, 40, 0);
        var f = _extractor.Extract(flow);
        Assert.Equal(0.0, f.FlowBytesPerSecond, 6);
        Assert.Equal(0.0, f.FlowPacketsPerSecond, 6);
    }
}
