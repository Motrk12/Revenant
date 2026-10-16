using Revenant.Agent.Communication;
using Xunit;

namespace Revenant.Agent.Tests;

public class BackendClientTests
{
    [Theory]
    [InlineData("""{"endpoint_id": 1, "accepted_events": 3, "detections": []}""", 1)]
    [InlineData("""{"accepted_events": 0}""", 0)]
    [InlineData("""{"endpoint_id": "one"}""", 0)]
    [InlineData("[1]", 0)]
    [InlineData("not json", 0)]
    public void ReadsTheEndpointIdTheBackendAssigned(string reply, int expected)
    {
        // Vault versions filed under any other id are invisible to recovery.
        Assert.Equal(expected, BackendClient.ParseAssignedEndpointId(reply));
    }
}
