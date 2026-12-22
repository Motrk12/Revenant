using System.Net;
using System.Net.Sockets;

namespace Revenant.Agent.Execution;

/// <summary>
/// The address ranges network isolation blocks: everything except the management server. Windows
/// Firewall lets a block rule win over any allow rule, so the exemption has to be expressed as the
/// block rule's own range list rather than as a separate allow rule.
/// </summary>
public static class Isolation
{
    public const string RuleName = "RevenantIsolation";

    /// <summary>Every IPv4 and IPv6 address except <paramref name="keep"/>, as netsh remoteip ranges.</summary>
    public static string RemoteRangesExcept(IEnumerable<IPAddress> keep)
    {
        var kept = keep.Select(a => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a).ToList();
        var v4 = Gaps(kept.Where(a => a.AddressFamily == AddressFamily.InterNetwork), uint.MaxValue, 4);
        var v6 = Gaps(kept.Where(a => a.AddressFamily == AddressFamily.InterNetworkV6), UInt128.MaxValue, 16);
        return string.Join(",", v4.Concat(v6));
    }

    /// <summary>The management server's addresses, from the URLs the agent already dials.</summary>
    public static IReadOnlyList<IPAddress> ManagementAddresses(params string[] urls)
    {
        var addresses = new List<IPAddress>();
        foreach (var url in urls)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
            {
                continue;
            }

            if (IPAddress.TryParse(uri.Host, out var literal))
            {
                addresses.Add(literal);
                continue;
            }

            try
            {
                addresses.AddRange(Dns.GetHostAddresses(uri.Host));
            }
            catch (SocketException)
            {
                // Unresolvable: isolate without the exemption rather than not at all.
            }
        }

        return addresses.Distinct().ToList();
    }

    private static IEnumerable<string> Gaps(IEnumerable<IPAddress> keep, UInt128 max, int width)
    {
        var points = keep.Select(ToNumber).Distinct().Order().ToList();
        UInt128 start = 0;
        foreach (var point in points)
        {
            if (point > start)
            {
                yield return Range(start, point - 1, width);
            }

            if (point == max)
            {
                yield break;
            }

            start = point + 1;
        }

        yield return Range(start, max, width);
    }

    private static string Range(UInt128 from, UInt128 to, int width) =>
        from == to ? ToAddress(from, width).ToString() : $"{ToAddress(from, width)}-{ToAddress(to, width)}";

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
