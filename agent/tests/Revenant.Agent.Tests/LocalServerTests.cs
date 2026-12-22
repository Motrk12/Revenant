using System.Net;
using System.Net.Sockets;
using Revenant.Agent.Monitoring;
using Xunit;

namespace Revenant.Agent.Tests;

public class LocalServerTests
{
    [Fact]
    public void OnlyAddressesOfThisPcCount()
    {
        var local = new HashSet<IPAddress> { IPAddress.Parse("192.168.1.20") };
        string[] urls = ["https://localhost:8443", "https://192.168.1.20:8100", "https://192.168.1.3:9000", "not a url"];
        Assert.Equal([8100, 8443], LocalServer.LocalPorts(urls, local).Order());
    }

    [Fact]
    public void FindsTheProcessBehindALocalPort()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // the agent's Windows API; the tests also run in the Linux SDK container
        }

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Assert.Contains(Environment.ProcessId, LocalServer.Pids($"https://127.0.0.1:{port}"));
        Assert.Empty(LocalServer.Pids($"https://203.0.113.7:{port}"));
    }
}
