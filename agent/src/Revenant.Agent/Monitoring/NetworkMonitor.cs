using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Revenant.Agent.Communication;
using Revenant.Agent.Configuration;

namespace Revenant.Agent.Monitoring;

/// <summary>
/// The agent's network sensor: captures this PC's own IPv4 traffic, assembles it into flows, and
/// turns each finished flow into a <c>network</c> feature sample for the model — the live-capture
/// counterpart to the recorded-flow replayer. Off unless <see cref="AgentOptions.CaptureNetwork"/>
/// is set, and silently inert (behaviour monitoring unaffected) when the agent is not elevated.
///
/// Flows to and from the management server are skipped: classifying the agent's own mTLS control
/// channel would be noise, and worse, a feedback loop where reporting creates flows that create
/// reports.
/// </summary>
public sealed class NetworkMonitor(IOptions<AgentOptions> options, ILogger<NetworkMonitor> logger) : IDisposable
{
    private readonly AgentOptions _options = options.Value;
    private readonly FlowTable _table = new();
    private readonly FlowFeatureExtractor _extractor = new();
    private readonly List<RawSocketCapture> _captures = [];
    private readonly Queue<FlowState> _finished = new();
    private readonly object _gate = new();
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private HashSet<IPAddress> _management = [];
    private bool _started;

    // Never queue more than one cycle could reasonably send; under a flood the rest are dropped so
    // the agent cannot drown the backend (or its own database) in benign flow rows.
    private const int MaxPerDrain = 200;
    private const int MaxQueued = 5_000;

    /// <summary>True once capture is actually running (elevated and at least one interface opened).</summary>
    public bool Capturing { get; private set; }

    public void Start()
    {
        if (_started || !_options.CaptureNetwork)
        {
            return;
        }

        _started = true;
        _management = ManagementAddresses();
        foreach (var address in LocalIPv4Addresses())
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
    }

    private void Ingest(ReadOnlyMemory<byte> bytes)
    {
        var ts = _clock.Elapsed.Ticks / 10; // 100-ns ticks -> microseconds
        if (!PacketParser.TryParse(bytes.Span, ts, out var packet))
        {
            return;
        }

        if (_management.Contains(packet.Key.A) || _management.Contains(packet.Key.B))
        {
            return; // our own control channel to the server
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
            while (_finished.Count > 0 && flows.Count < MaxPerDrain)
            {
                flows.Add(_finished.Dequeue());
            }
        }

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
                SourceIp = RemoteOf(flow),
            });
        }

        return samples;
    }

    private string? RemoteOf(FlowState flow)
    {
        // The flow's forward source is whoever initiated it. For traffic the PC received, that is the
        // remote attacker; for traffic the PC started, the remote is the destination. Either way the
        // address that is not ours is the one to report.
        var forward = flow.ForwardSource;
        return _localSet.Contains(forward) ? null : forward.ToString();
    }

    private HashSet<IPAddress> _localSet = [];

    private List<IPAddress> LocalIPv4Addresses()
    {
        var addresses = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up
                        && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(a => a.Address)
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a))
            .Distinct()
            .ToList();
        _localSet = [.. addresses];
        return addresses;
    }

    private HashSet<IPAddress> ManagementAddresses()
    {
        var hosts = new HashSet<IPAddress>();
        foreach (var url in new[] { _options.BackendUrl, _options.VaultUrl })
        {
            if (Uri.TryCreate(url, UriKind.Absolute, out var uri) && IPAddress.TryParse(uri.Host, out var ip))
            {
                hosts.Add(ip);
            }
        }

        return hosts;
    }

    private void OnCaptureError(Exception ex) =>
        logger.LogWarning(ex, "network capture stopped on an interface; behaviour monitoring continues");

    public void Dispose()
    {
        foreach (var capture in _captures)
        {
            capture.Dispose();
        }
    }
}
