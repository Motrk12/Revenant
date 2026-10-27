using System.Net;

namespace Revenant.Agent.Monitoring;

/// <summary>
/// Assembles parsed packets into bidirectional flows and hands back each flow once it ends — on
/// FIN/RST, after an idle gap, or after a hard cap on how long a flow may run. Bounded on purpose:
/// a flood opens a flow per source, so the table caps how many it tracks and evicts the oldest
/// rather than growing without limit.
/// </summary>
public sealed class FlowTable(
    TimeSpan? idleTimeout = null, TimeSpan? flowTimeout = null, int maxFlows = 20_000)
{
    private readonly long _idleMicros = (long)(idleTimeout ?? TimeSpan.FromSeconds(15)).TotalMicroseconds;
    private readonly long _flowMicros = (long)(flowTimeout ?? TimeSpan.FromSeconds(120)).TotalMicroseconds;
    private readonly Dictionary<FlowKey, FlowState> _flows = new();

    public int ActiveCount => _flows.Count;

    /// <summary>Record a packet. Returns a flow if this packet ended one (a reset or a both-sides close).</summary>
    public FlowState? Offer(ParsedPacket packet)
    {
        if (_flows.TryGetValue(packet.Key, out var flow))
        {
            var direction = packet.SourceIp.Equals(flow.ForwardSource)
                ? FlowDirection.Forward
                : FlowDirection.Backward;
            flow.Add(packet.Observation, direction);
            if (flow.Finished)
            {
                _flows.Remove(packet.Key);
                return flow;
            }

            return null;
        }

        if (_flows.Count >= maxFlows)
        {
            EvictOldest();
        }

        _flows[packet.Key] = new FlowState(
            packet.Key, packet.Observation, FlowDirection.Forward,
            packet.SourceIp, packet.DestinationPort);
        return null;
    }

    /// <summary>Flows that have gone idle or outlived the flow timeout, removed from the table.
    /// Call every cycle with the current capture clock (microseconds).</summary>
    public List<FlowState> Expired(long nowMicros)
    {
        var keys = new List<FlowKey>();
        foreach (var (key, flow) in _flows)
        {
            if (nowMicros - flow.LastMicros >= _idleMicros || nowMicros - flow.FirstMicros >= _flowMicros)
            {
                keys.Add(key);
            }
        }

        var done = new List<FlowState>(keys.Count);
        foreach (var key in keys)
        {
            done.Add(_flows[key]);
            _flows.Remove(key);
        }

        return done;
    }

    /// <summary>Every remaining flow, emptied — for shutdown.</summary>
    public List<FlowState> DrainAll()
    {
        var all = _flows.Values.ToList();
        _flows.Clear();
        return all;
    }

    private void EvictOldest()
    {
        FlowKey oldestKey = default;
        var oldest = long.MaxValue;
        foreach (var (key, flow) in _flows)
        {
            if (flow.FirstMicros < oldest)
            {
                oldest = flow.FirstMicros;
                oldestKey = key;
            }
        }

        _flows.Remove(oldestKey);
    }
}
