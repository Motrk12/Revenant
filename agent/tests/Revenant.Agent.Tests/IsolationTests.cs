using System.Net;
using Revenant.Agent.Execution;
using Xunit;

namespace Revenant.Agent.Tests;

public class IsolationTests
{
    private const string AllV6 = "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";

    [Fact]
    public void BlocksEverythingButTheManagementServer()
    {
        var ranges = Isolation.RemoteRangesExcept([IPAddress.Parse("192.168.1.128")]);
        Assert.Equal($"0.0.0.0-192.168.1.127,192.168.1.129-255.255.255.255,{AllV6}", ranges);
    }

    [Fact]
    public void KeepsSeveralAddressesAndTheEdgesOfTheRange()
    {
        var ranges = Isolation.RemoteRangesExcept([
            IPAddress.Parse("10.0.0.2"), IPAddress.Parse("0.0.0.0"), IPAddress.Parse("10.0.0.4"),
            IPAddress.Parse("10.0.0.2"), IPAddress.Parse("255.255.255.255"),
        ]);
        Assert.Equal($"0.0.0.1-10.0.0.1,10.0.0.3,10.0.0.5-255.255.255.254,{AllV6}", ranges);
    }

    [Fact]
    public void WithNothingToKeepEverythingIsBlocked()
    {
        Assert.Equal($"0.0.0.0-255.255.255.255,{AllV6}", Isolation.RemoteRangesExcept([]));
    }

    [Fact]
    public void ReadsTheServerFromTheUrlsTheAgentDials()
    {
        var keep = Isolation.ManagementAddresses(
            "https://192.168.1.128:8443", "http://192.168.1.128:8100", "not a url");
        Assert.Equal([IPAddress.Parse("192.168.1.128")], keep);
    }
}
