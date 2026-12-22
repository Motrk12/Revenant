using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Revenant.Agent.Communication;

/// <summary>A management server that answered a discovery question.</summary>
public sealed record DiscoveredServer(IPAddress Address, int AgentApiPort, int VaultPort, int ConsolePort)
{
    public string BackendUrl => $"https://{Address}:{AgentApiPort}";
    // Across the network the vault only speaks TLS (see VaultClient.Secure).
    public string VaultUrl => $"https://{Address}:{VaultPort}";
    public string ConsoleUrl => $"http://{Address}:{ConsolePort}";
}

/// <summary>
/// Finds the management server on the local network when its address has changed: a home router
/// hands the management server a new one now and then, and an agent still dialling the old address can no
/// longer report. The agent broadcasts a short UDP question; the server's answer names its ports
/// and the SHA-256 of its CA certificate, and only an answer carrying this agent's own CA is taken.
///
/// An answer only says where to dial. Trust still comes from mutual TLS against the pinned CA and
/// from the Ed25519 signature on every command, so a forged answer can at most point the agent at a
/// server it then refuses.
/// </summary>
public static class ServerDiscovery
{
    public const int Port = 8444;
    public static readonly byte[] Question = Encoding.ASCII.GetBytes("revenant-discover/1");

    /// <summary>SHA-256 of a certificate file's DER bytes, lowercase hex, or null when unreadable.</summary>
    public static string? CaFingerprint(string caCertPath)
    {
        try
        {
            using var ca = new X509Certificate2(caCertPath);
            return Convert.ToHexString(SHA256.HashData(ca.RawData)).ToLowerInvariant();
        }
        catch (Exception ex) when (ex is IOException or CryptographicException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// The server described by one reply, or null when the reply is not a Revenant answer or names
    /// a different CA. A null <paramref name="expectedCaSha256"/> accepts any CA: only for a PC that
    /// has not enrolled yet, which then shows the address to the person for them to confirm.
    /// </summary>
    public static DiscoveredServer? Parse(byte[] reply, IPAddress from, string? expectedCaSha256)
    {
        try
        {
            using var doc = JsonDocument.Parse(reply);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || Text(root, "service") != "revenant"
                || !root.TryGetProperty("version", out var version) || version.ValueKind != JsonValueKind.Number || version.GetInt32() != 1)
            {
                return null;
            }

            if (expectedCaSha256 is not null
                && !string.Equals(Text(root, "ca_sha256"), expectedCaSha256, StringComparison.OrdinalIgnoreCase))
            {
                return null; // another Revenant install, or someone pretending to be one
            }

            var agentApi = PortOf(root, "agent_api_port");
            var vault = PortOf(root, "vault_port");
            var console = PortOf(root, "console_port") ?? 8000;
            return agentApi is null || vault is null
                ? null
                : new DiscoveredServer(from, agentApi.Value, vault.Value, console);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException)
        {
            return null;
        }
    }

    /// <summary>Ask every attached network, and return the first acceptable answer within <paramref name="wait"/>.</summary>
    public static async Task<DiscoveredServer?> FindAsync(string? expectedCaSha256, TimeSpan wait, CancellationToken ct)
    {
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Any, 0)) { EnableBroadcast = true };
        foreach (var target in BroadcastTargets())
        {
            try
            {
                await udp.SendAsync(Question, new IPEndPoint(target, Port), ct);
            }
            catch (SocketException)
            {
                // an interface that cannot broadcast; the others may still reach the server
            }
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(wait);
        try
        {
            while (true)
            {
                var received = await udp.ReceiveAsync(timeout.Token);
                var server = Parse(received.Buffer, received.RemoteEndPoint.Address, expectedCaSha256);
                if (server is not null)
                {
                    return server;
                }
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return null;
        }
        catch (SocketException)
        {
            return null; // Windows reports an ICMP "port unreachable" from a host without the server
        }
    }

    /// <summary>The limited broadcast plus each up interface's own subnet broadcast address.</summary>
    private static IEnumerable<IPAddress> BroadcastTargets()
    {
        var targets = new HashSet<IPAddress> { IPAddress.Broadcast };
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
            {
                continue;
            }

            foreach (var unicast in nic.GetIPProperties().UnicastAddresses)
            {
                if (unicast.Address.AddressFamily != AddressFamily.InterNetwork || unicast.IPv4Mask is null)
                {
                    continue;
                }

                var address = unicast.Address.GetAddressBytes();
                var mask = unicast.IPv4Mask.GetAddressBytes();
                var broadcast = new byte[4];
                for (var i = 0; i < 4; i++)
                {
                    broadcast[i] = (byte)(address[i] | ~mask[i]);
                }

                targets.Add(new IPAddress(broadcast));
            }
        }

        return targets;
    }

    private static string? Text(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static int? PortOf(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number
        && value.TryGetInt32(out var port) && port is > 0 and < 65536
            ? port
            : null;
}
