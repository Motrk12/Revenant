using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Revenant.Agent.Execution;

/// <summary>What this PC's own network connection depends on.</summary>
public sealed record LocalNetwork(
    IReadOnlyList<(IPAddress Address, int PrefixLength)> Own,
    IReadOnlyList<IPAddress> Gateways,
    IReadOnlyList<IPAddress> DnsServers,
    IReadOnlyList<IPAddress> DhcpServers)
{
    public static LocalNetwork Current()
    {
        var connected = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .Select(n => n.GetIPProperties())
            .ToList();
        return new LocalNetwork(
            [.. connected.SelectMany(p => p.UnicastAddresses).Select(a => (Plain(a.Address), a.PrefixLength))],
            Real(connected.SelectMany(p => p.GatewayAddresses).Select(g => g.Address)),
            Real(connected.SelectMany(p => p.DnsAddresses)),
            Real(connected.SelectMany(p => p.DhcpServerAddresses)));
    }

    /// <summary>
    /// Why an address must not be blocked, or null when it may. The sender's address in a packet can be
    /// made up: with a flood that claims to come from the router, an attacker would otherwise have this PC
    /// cut itself off.
    /// </summary>
    public string? WhyNotBlock(IPAddress address)
    {
        address = Plain(address);
        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)
            || Own.Any(o => o.Address.Equals(address)))
        {
            return "is this PC itself";
        }

        if (IsForMany(address))
        {
            return "is not one computer but an address for many (broadcast or multicast)";
        }

        return Gateways.Contains(address) ? "is this PC's router; blocking it would cut the PC off"
            : DnsServers.Contains(address) ? "is the DNS server this PC uses; blocking it would break its connection"
            : DhcpServers.Contains(address) ? "is the server this PC has its address from; blocking it would cut the PC off"
            : null;
    }

    private bool IsForMany(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return address.IsIPv6Multicast;
        }

        var value = Number(address);
        return value >> 28 >= 0xE // 224.0.0.0 and up: multicast, reserved, broadcast
            || Own.Any(o => o.Address.AddressFamily == AddressFamily.InterNetwork && o.PrefixLength is > 0 and < 31
                && value == (Number(o.Address) | (uint.MaxValue >> o.PrefixLength)));
    }

    private static uint Number(IPAddress v4) => System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(v4.GetAddressBytes());

    private static List<IPAddress> Real(IEnumerable<IPAddress> addresses) =>
        [.. addresses.Select(Plain).Where(a => !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any)).Distinct()];

    /// <summary>An address as it is compared and written into a rule: IPv4 as IPv4, and without the
    /// number of the network card that a link-local IPv6 address carries.</summary>
    public static IPAddress Plain(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : new IPAddress(address.GetAddressBytes());
}
