using System.Net;

namespace Revenant.Agent.Monitoring;

/// <summary>
/// Assembles parsed packets into bidirectional flows and hands back each flow once it ends — on
/// FIN/RST, after an idle gap, or after a hard cap on how long a flow may run. Bounded on purpose:
/// a flood opens a flow per source, so the table caps how many it tracks and evicts the oldest
/// rather than growing without limit.
///
/// It remembers for an hour who began a conversation it has handed back. What still comes of it later
/// belongs to the same side, as CICFlowMeter counts it too, and is not mistaken for something new:
/// every closed connection is followed by one last acknowledgement, which on its own looked like a
/// port scan to the network model. An established connection this PC opened may also be silent until
/// the hard cap. One that came from outside, or from this PC to itself, is still handed back after the
/// short idle gap, so an attack is not reported later than before.
/// </summary>
/// <param name="isOurs">Whether an address is one of this PC's.</param>
public sealed class FlowTable(
    TimeSpan? idleTimeout = null, TimeSpan? flowTimeout = null, int maxFlows = 20_000,
    Func<IPAddress, bool>? isOurs = null)
{
    private const long RememberMicros = 3_600_000_000;

    private readonly record struct Earlier(IPAddress Initiator, int DestinationPort, long LastMicros, bool Closed);

    private readonly Dictionary<FlowKey, Earlier> _earlier = new();
    private readonly long _idleMicros = (long)(idleTimeout ?? TimeSpan.FromSeconds(15)).TotalMicroseconds;
    private readonly long _flowMicros = (long)(flowTimeout ?? TimeSpan.FromSeconds(120)).TotalMicroseconds;
    private readonly Dictionary<FlowKey, FlowState> _flows = new();

    public int ActiveCount => _flows.Count;

    /// <summary>Record a packet. Returns a flow if this packet ended one (a reset or a both-sides close).</summary>
    public FlowState? Offer(ParsedPacket packet)
    {
        if (_flows.TryGetValue(packet.Key, out var flow))
        {
            flow.Add(packet.Observation, DirectionOf(packet, flow.ForwardSource, flow.DestinationPort));
            if (flow.Finished)
            {
                _flows.Remove(packet.Key);
                Remember(packet.Key, flow);
                return flow;
            }

            return null;
        }

        var tcp = packet.Key.Protocol == 6;
        var (initiator, port) = (packet.SourceIp, packet.DestinationPort);
        if (_earlier.Remove(packet.Key, out var earlier) && !(tcp && packet.Begins)
            && packet.Observation.TimestampMicros - earlier.LastMicros < RememberMicros)
        {
            if (earlier.Closed)
            {
                _earlier[packet.Key] = earlier; // the last packets of a connection that is over
                return null;
            }

            (initiator, port) = (earlier.Initiator, earlier.DestinationPort);
        }

        if (_flows.Count >= maxFlows)
        {
            EvictOldest();
        }

        _flows[packet.Key] = new FlowState(
            packet.Key, packet.Observation, DirectionOf(packet, initiator, port), initiator, port, packet.Begins);
        return null;
    }

    /// <summary>Which side of the conversation sent this. When the PC talks to itself both have the same address, and
    /// only the port tells the question from the answer.</summary>
    private static FlowDirection DirectionOf(ParsedPacket packet, IPAddress initiator, int destinationPort) =>
        packet.SourceIp.Equals(initiator) && (!packet.ToItself || packet.DestinationPort == destinationPort)
            ? FlowDirection.Forward
            : FlowDirection.Backward;

    private void Remember(FlowKey key, FlowState flow)
    {
        if (_earlier.Count >= maxFlows)
        {
            _earlier.Clear(); // a flood; nothing worse happens than a few more flows
        }

        _earlier[key] = new Earlier(flow.ForwardSource, flow.DestinationPort, flow.LastMicros, flow.Finished);
    }

    /// <summary>Flows that have gone idle or outlived the flow timeout, removed from the table.
    /// Call every cycle with the current capture clock (microseconds).</summary>
    public List<FlowState> Expired(long nowMicros)
    {
        var keys = new List<FlowKey>();
        foreach (var (key, flow) in _flows)
        {
            var idle = flow is { Established: true, ToItself: false } && isOurs?.Invoke(flow.ForwardSource) == true
                ? _flowMicros
                : _idleMicros;
            if (nowMicros - flow.LastMicros >= idle || nowMicros - flow.FirstMicros >= _flowMicros)
            {
                keys.Add(key);
            }
        }

        var done = new List<FlowState>(keys.Count);
        foreach (var key in keys)
        {
            done.Add(_flows[key]);
            Remember(key, _flows[key]);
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
