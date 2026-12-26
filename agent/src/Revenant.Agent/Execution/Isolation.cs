using System.Net;
using System.Net.Sockets;

namespace Revenant.Agent.Execution;

/// <summary>
/// The firewall rules that cut this PC off from everything except the management server. Windows
/// Firewall lets a block rule win over any allow rule, so what stays possible has to be left out of the
/// block rules instead of being allowed by another one.
///
/// Two things besides the server are left out, and only on the local network. Asking the router for an
/// address (DHCP, UDP port 67): without it the PC loses its address after some hours, and the server can
/// not reach it to end the isolation. And asking where the server is (UDP port 8444): the server's own
/// address changes too. Names are not looked up for either, so DNS is blocked.
/// </summary>
public static class Isolation
{
    public const string RuleName = "RevenantIsolation";

    // Every UDP port at the other end, except 67 and 8444 (ServerDiscovery.Port).
    private const string OtherUdpPorts = "0-66,68-8443,8445-65535";

    // What can carry data on the local network besides TCP and UDP: ping, and the tunnels (IPv6 in IPv4,
    // GRE, IPsec). The rule for everywhere else needs no such list: it blocks every protocol.
    private static readonly string[] OtherProtocols = ["icmpv4", "41", "47", "50", "51"];

    private static readonly Range AllV4 = new(0, uint.MaxValue);
    private static readonly Range AllV6 = new(0, UInt128.MaxValue);

    // Addresses only a local network has, and the broadcast to it.
    private static readonly Range[] PrivateNetworks =
    [
        Network(IPAddress.Parse("10.0.0.0"), 8), Network(IPAddress.Parse("172.16.0.0"), 12),
        Network(IPAddress.Parse("192.168.0.0"), 16), Network(IPAddress.Parse("169.254.0.0"), 16),
        Network(IPAddress.Broadcast, 32),
    ];

    private readonly record struct Range(UInt128 From, UInt128 To);

    /// <summary>What to add to the firewall, as the arguments after <c>add rule name=…</c>.</summary>
    /// <param name="keep">The management server's addresses.</param>
    public static IReadOnlyList<string> Rules(IReadOnlyCollection<IPAddress> keep, LocalNetwork network)
    {
        // The local network usually has private addresses. Some do not, so what this PC is in counts too.
        var near = Merge([
            .. PrivateNetworks,
            .. network.Own.Where(o => o.Address.AddressFamily == AddressFamily.InterNetwork).Select(o => Network(o.Address, o.PrefixLength)),
            .. network.DhcpServers.Where(a => a.AddressFamily == AddressFamily.InterNetwork).Select(a => Network(a, 32)),
        ]);
        var server = Points(keep, AddressFamily.InterNetwork);
        var elsewhere = Text(Subtract(AllV4, [.. near, .. server]), 4)
            .Concat(Text(Subtract(AllV6, Points(keep, AddressFamily.InterNetworkV6)), 16));
        var nearby = string.Join(",", Text(near.SelectMany(n => Subtract(n, server)), 4));
        return
        [
            .. new[] { "out", "in" }.SelectMany(dir => new[]
            {
                $"dir={dir} action=block remoteip={string.Join(",", elsewhere)}",
                $"dir={dir} action=block protocol=tcp remoteip={nearby}",
                $"dir={dir} action=block protocol=udp remoteport={OtherUdpPorts} remoteip={nearby}",
            }.Concat(OtherProtocols.Select(p => $"dir={dir} action=block protocol={p} remoteip={nearby}"))),
        ];
    }

    /// <summary>The management server's addresses, from the URLs the agent dials now. Empty when none of
    /// them can be resolved.</summary>
    public static IReadOnlyList<IPAddress> ManagementAddresses(IEnumerable<string> urls)
    {
        var addresses = new List<IPAddress>();
        foreach (var host in urls.Select(u => Uri.TryCreate(u, UriKind.Absolute, out var uri) ? uri.Host : null).OfType<string>().Distinct())
        {
            if (IPAddress.TryParse(host, out var literal))
            {
                addresses.Add(literal);
                continue;
            }

            try
            {
                addresses.AddRange(Dns.GetHostAddresses(host));
            }
            catch (SocketException)
            {
                // Unresolvable: isolate without the exemption rather than not at all.
            }
        }

        return addresses.Select(LocalNetwork.Plain).Distinct().ToList();
    }

    private static Range[] Points(IEnumerable<IPAddress> addresses, AddressFamily family) =>
        [.. addresses.Select(LocalNetwork.Plain).Where(a => a.AddressFamily == family).Select(ToNumber).Select(n => new Range(n, n))];

    /// <summary>The addresses of the network an address is in.</summary>
    private static Range Network(IPAddress address, int prefix)
    {
        var rest = prefix == 0 ? uint.MaxValue : (uint)((1UL << (32 - prefix)) - 1);
        var first = (uint)ToNumber(address) & ~rest;
        return new Range(first, first | rest);
    }

    private static List<Range> Merge(IEnumerable<Range> ranges)
    {
        var merged = new List<Range>();
        foreach (var range in ranges.OrderBy(r => r.From))
        {
            if (merged.Count > 0 && range.From <= merged[^1].To + 1)
            {
                merged[^1] = merged[^1] with { To = UInt128.Max(merged[^1].To, range.To) };
            }
            else
            {
                merged.Add(range);
            }
        }

        return merged;
    }

    /// <summary>What is left of a range without the others.</summary>
    private static IEnumerable<Range> Subtract(Range whole, IEnumerable<Range> others)
    {
        var start = whole.From;
        foreach (var hole in others.Where(o => o.To >= whole.From && o.From <= whole.To).OrderBy(o => o.From))
        {
            if (hole.From > start)
            {
                yield return new Range(start, hole.From - 1);
            }

            if (hole.To >= whole.To)
            {
                yield break;
            }

            start = UInt128.Max(start, hole.To + 1);
        }

        yield return new Range(start, whole.To);
    }

    private static IEnumerable<string> Text(IEnumerable<Range> ranges, int width) =>
        ranges.Select(r => r.From == r.To ? ToAddress(r.From, width).ToString() : $"{ToAddress(r.From, width)}-{ToAddress(r.To, width)}");

    private static UInt128 ToNumber(IPAddress address)
    {
        UInt128 value = 0;
        foreach (var b in address.GetAddressBytes())
        {
            value = (value << 8) | b;
        }

        return value;
    }

    private static IPAddress ToAddress(UInt128 value, int width)
    {
        var bytes = new byte[width];
        for (var i = width - 1; i >= 0; i--)
        {
            bytes[i] = (byte)(value & 0xFF);
            value >>= 8;
        }

        return new IPAddress(bytes);
    }
}
