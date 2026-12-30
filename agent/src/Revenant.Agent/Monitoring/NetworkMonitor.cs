using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Revenant.Agent.Communication;
using Revenant.Agent.Configuration;
using Revenant.Agent.Execution;

namespace Revenant.Agent.Monitoring;

/// <summary>
/// The agent's network sensor: captures this PC's own IPv4 traffic, assembles it into flows, and
/// turns each finished flow into a <c>network</c> feature sample for the model — the live-capture
/// counterpart to the recorded-flow replayer. Off unless <see cref="AgentOptions.CaptureNetwork"/>
/// is set, and silently inert (behaviour monitoring unaffected) when the agent is not elevated.
///
/// The agent's own traffic to the management server is skipped: classifying its mTLS control channel
/// would be noise, and worse, a feedback loop where reporting creates flows that create reports.
/// Only that traffic: connections to the agent API and vault ports, and the discovery broadcast.
/// Everything else to or from the server's address is still watched, because when the management
/// server runs on this PC its address is this PC's own address.
///
/// Two more things are left out, because they look like single probes of a port scan and are none:
/// packets for everybody on the network (devices announcing themselves), and what is left of a
/// connection of this PC's whose beginning was not seen.
///
/// While it runs, a firewall rule lets it see what arrives. Whether that works is checked all the time,
/// because without it no attack from another device is noticed.
/// </summary>
public sealed class NetworkMonitor(IOptions<AgentOptions> options, Firewall firewall, ILogger<NetworkMonitor> logger) : IDisposable
{
    private const int UdpProtocol = 17;

    // Windows numbers its own outgoing connections from here on.
    private const int FirstClientPort = 49152;

    private readonly AgentOptions _options = options.Value;
    private FlowTable _table = new();
    private readonly FlowFeatureExtractor _extractor = new();
    private readonly List<RawSocketCapture> _captures = [];
    private readonly Queue<FlowState> _finished = new();
    private readonly IncomingCheck _incoming = new();
    private readonly object _gate = new();
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    // Replaced whole (never changed in place) when the server moves, so the capture threads reading
    // it need no lock.
    private volatile IReadOnlySet<(IPAddress Address, int Port)> _controlChannel = new HashSet<(IPAddress, int)>();
    private bool _started;
    private bool _warned;

    // Never queue more than one cycle could reasonably send; under a flood the rest are dropped so
    // the agent cannot drown the backend (or its own database) in benign flow rows.
    private const int MaxPerDrain = 200;
    private const int MaxQueued = 5_000;

    /// <summary>True once capture is actually running (elevated and at least one interface opened).</summary>
    public bool Capturing { get; private set; }

    /// <summary>True when a firewall keeps from the sensor what arrives, so attacks from other devices go unseen.</summary>
    public bool IncomingHidden { get; private set; }

    public void Start()
    {
        if (_started)
        {
            return;
        }

        _started = true;
        if (!_options.CaptureNetwork)
        {
            firewall.HideIncoming(Environment.ProcessPath); // left behind if the agent was ended by force
            return;
        }

        UseServer(_options.BackendUrl, _options.VaultUrl);
        var addresses = LocalIPv4Addresses();
        _table = new FlowTable(isOurs: _localSet.Contains);
        foreach (var address in addresses)
        {
            try
            {
                var capture = new RawSocketCapture(address, Ingest, OnCaptureError);
                capture.Start();
                _captures.Add(capture);
                logger.LogInformation("network capture started on {Address}", address);
            }
            catch (SocketException ex)
            {
                // Access denied => not elevated. Report once and carry on without network capture.
                logger.LogWarning(
                    "network capture needs administrator rights and is off ({Reason}); "
                    + "behaviour monitoring is unaffected", ex.SocketErrorCode);
                return;
            }
        }

        Capturing = _captures.Count > 0;
        if (Capturing && !firewall.ShowIncoming(Environment.ProcessPath))
        {
            logger.LogWarning("Windows Firewall did not take the rule that lets the agent see incoming connections");
        }
    }

    private void Ingest(ReadOnlyMemory<byte> bytes)
    {
        var ts = _clock.Elapsed.Ticks / 10; // 100-ns ticks -> microseconds
        if (!PacketParser.TryParse(bytes.Span, ts, out var packet))
        {
            return;
        }

        if (IsControlChannel(packet.Key, _controlChannel))
        {
            return; // our own traffic to the server
        }

        if (IsForEverybody(packet.DestinationIp, _broadcasts))
        {
            return;
        }

        lock (_gate)
        {
            var finished = _table.Offer(packet);
            if (finished is not null && _finished.Count < MaxQueued)
            {
                _finished.Enqueue(finished);
            }
        }
    }

    /// <summary>Finished and timed-out flows since the last call, as network feature samples. Called
    /// once per agent cycle by the worker.</summary>
    public List<FeatureSample> DrainCompleted()
    {
        if (!Capturing)
        {
            return [];
        }

        List<FlowState> flows;
        lock (_gate)
        {
            var now = _clock.Elapsed.Ticks / 10;
            flows = _table.Expired(now);
            flows.ForEach(_incoming.Add);
            flows.RemoveAll(f => !SaysSomething(f, _localSet));
            while (_finished.Count > 0 && flows.Count < MaxPerDrain)
            {
                var flow = _finished.Dequeue();
                _incoming.Add(flow);
                if (SaysSomething(flow, _localSet))
                {
                    flows.Add(flow);
                }
            }
        }

        WatchForHiddenPackets();
        var samples = new List<FeatureSample>(flows.Count);
        foreach (var flow in flows.Take(MaxPerDrain))
        {
            samples.Add(new FeatureSample
            {
                Kind = "network",
                Values = _extractor.Extract(flow),
                // The remote end of the flow: what the backend blocks if the model calls it an attack.
                Suspect = null,
                TechniqueHint = null,
                SourceIp = SourceOf(flow, _localSet),
            });
        }

        return samples;
    }

    private void WatchForHiddenPackets()
    {
        IncomingHidden = _incoming.Hidden;
        if (IncomingHidden && !_warned)
        {
            // The rule may have been removed since. When it is back and this goes on, it is something else.
            var added = firewall.ShowIncoming(Environment.ProcessPath);
            logger.LogWarning(
                "none of this PC's last connections was seen from both sides: a firewall hides what arrives, so attacks from "
                + "other devices go unseen. The rule {Rule} was added again: {Added}", Firewall.SensorRule, added);
        }
        else if (!IncomingHidden && _warned)
        {
            logger.LogInformation("incoming connections are seen again");
        }

        _warned = IncomingHidden;
    }

    /// <summary>
    /// The address the server is told a flow came from: whoever began it, if that was another device, and nothing
    /// if this PC did. A flow from this PC to its own address came from 127.0.0.1. The server then judges it like an
    /// attack from outside, since its target is this PC, but has no address to block. Until 0.3.1 such a flow was
    /// reported as half a connection of the PC's own, which the server leaves out: whoever tried an attack on the
    /// very laptop it ran on saw nothing at all.
    /// </summary>
    public static string? SourceOf(FlowState flow, IReadOnlySet<IPAddress> ours) =>
        flow.ToItself ? IPAddress.Loopback.ToString()
        : ours.Contains(flow.ForwardSource) ? null
        : flow.ForwardSource.ToString();

    /// <summary>Whether a packet is addressed to every device on the network: multicast, or a broadcast.</summary>
    public static bool IsForEverybody(IPAddress destination, IReadOnlySet<IPAddress> broadcasts) =>
        (destination.GetAddressBytes()[0] & 0xF0) == 0xE0
        || destination.Equals(IPAddress.Broadcast) || broadcasts.Contains(destination);

    /// <summary>The address that reaches everybody on the network this address is in.</summary>
    public static IPAddress BroadcastOf(IPAddress address, IPAddress mask) =>
        new([.. address.GetAddressBytes().Zip(mask.GetAddressBytes(), (a, m) => (byte)(a | ~m))]);

    /// <summary>
    /// False for the rest of a TCP connection this PC opened. The same from outside is still reported
    /// when it is for one of this PC's services: a flood can be made of such packets, and the server
    /// recognises one by their number.
    /// </summary>
    public static bool SaysSomething(FlowState flow, IReadOnlySet<IPAddress> ours) =>
        flow.BeginningSeen || (!ours.Contains(flow.ForwardSource) && flow.DestinationPort < FirstClientPort);

    private HashSet<IPAddress> _localSet = [];
    private HashSet<IPAddress> _broadcasts = [];

    private List<IPAddress> LocalIPv4Addresses()
    {
        var addresses = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up
                        && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a.Address))
            .ToList();
        _localSet = [.. addresses.Select(a => a.Address)];
        _broadcasts = [.. addresses.Where(a => a.PrefixLength < 31).Select(a => BroadcastOf(a.Address, a.IPv4Mask))];
        return [.. _localSet];
    }

    /// <summary>Where the agent reports from now on; called again when discovery finds the server at a
    /// new address, so the skipped traffic follows it.</summary>
    public void UseServer(string backendUrl, string vaultUrl) =>
        _controlChannel = ControlChannel(backendUrl, vaultUrl);

    /// <summary>The far ends of the agent's own connections, as (address, port) from the agent API
    /// and vault URLs. A URL naming a host rather than an address adds nothing.</summary>
    public static IReadOnlySet<(IPAddress Address, int Port)> ControlChannel(params string[] urls)
    {
        var ends = new HashSet<(IPAddress, int)>();
        foreach (var url in urls)
        {
            if (Uri.TryCreate(url, UriKind.Absolute, out var uri) && IPAddress.TryParse(uri.Host, out var ip))
            {
                ends.Add((ip, uri.Port));
            }
        }

        return ends;
    }

    /// <summary>
    /// True for the agent's own traffic to the management server: a connection with the agent API or
    /// the vault at one end, or the UDP discovery question and answer. Address and port together:
    /// matching the server's address alone dropped every packet when the server runs on this PC
    /// (its address is then this PC's own, one end of everything the PC sends or receives), and
    /// with it every attack on this PC. The price is that connections to those two ports from
    /// elsewhere go unwatched; a scan of this PC still shows on every other port.
    /// </summary>
    public static bool IsControlChannel(FlowKey key, IReadOnlySet<(IPAddress Address, int Port)> controlChannel) =>
        controlChannel.Contains((key.A, key.PortA))
        || controlChannel.Contains((key.B, key.PortB))
        || (key.Protocol == UdpProtocol && (key.PortA == ServerDiscovery.Port || key.PortB == ServerDiscovery.Port));

    private void OnCaptureError(Exception ex) =>
        logger.LogWarning(ex, "network capture stopped on an interface; behaviour monitoring continues");

    public void Dispose()
    {
        if (_captures.Count == 0)
        {
            return;
        }

        foreach (var capture in _captures)
        {
            capture.Dispose();
        }

        _captures.Clear();
        firewall.HideIncoming(Environment.ProcessPath);
    }
}
