using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace Revenant.Agent.Monitoring;

/// <summary>
/// The management server's own processes, when it runs on this same PC (a demonstration or test
/// set-up). The vault writes a copy of every changed file, so during an attack it writes as much as the
/// attacker does, and naming it as the suspect would make the system stop itself.
/// </summary>
public static class LocalServer
{
    /// <summary>The processes that listen where the agent dials, or none when that is another machine.</summary>
    public static IReadOnlySet<int> Pids(params string[] urls)
    {
        var ports = LocalPorts(urls, LocalAddresses());
        return ports.Count == 0 ? new HashSet<int>() : Listeners().Where(l => ports.Contains(l.Port)).Select(l => l.Pid).ToHashSet();
    }

    /// <summary>The ports of those URLs that point at this machine.</summary>
    public static IReadOnlySet<int> LocalPorts(IEnumerable<string> urls, IReadOnlySet<IPAddress> local)
    {
        var ports = new HashSet<int>();
        foreach (var url in urls)
        {
            if (Uri.TryCreate(url, UriKind.Absolute, out var uri)
                && (uri.IsLoopback || (IPAddress.TryParse(uri.Host, out var address) && local.Contains(address))))
            {
                ports.Add(uri.Port);
            }
        }

        return ports;
    }

    private static HashSet<IPAddress> LocalAddresses() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(a => a.Address)
            .ToHashSet();

    private static IEnumerable<(int Port, int Pid)> Listeners()
    {
        const int ipv4 = 2, ownerPidListener = 3, rowSize = 24;
        var size = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref size, false, ipv4, ownerPidListener, 0);
        var found = new List<(int, int)>();
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, false, ipv4, ownerPidListener, 0) != 0)
            {
                return found; // the table grew in between; the next cycle reads it again
            }

            for (var i = 0; i < Marshal.ReadInt32(buffer); i++)
            {
                var row = buffer + 4 + (i * rowSize); // state, address, port, remote address, remote port, pid
                var port = (Marshal.ReadByte(row, 8) << 8) | Marshal.ReadByte(row, 9); // network byte order
                found.Add((port, Marshal.ReadInt32(row, 20)));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return found;
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sorted, int family, int tableClass, uint reserved);
}
