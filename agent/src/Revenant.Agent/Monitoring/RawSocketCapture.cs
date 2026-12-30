using System.Net;
using System.Net.Sockets;

namespace Revenant.Agent.Monitoring;

/// <summary>
/// Captures the IPv4 packets in and out of one network interface using a receive-all raw socket —
/// no third-party driver (Npcap) needed, but it requires administrator rights, which the agent
/// service has. It does one job: read packets and hand their bytes to a callback. All flow logic
/// lives elsewhere, so this thin, OS-bound piece needs no unit tests.
///
/// Windows Firewall hides the incoming TCP packets unless a rule lets this program receive
/// (<see cref="Execution.Firewall.ShowIncoming"/>). Such a rule also reaches a socket that is already open.
/// </summary>
/// <remarks>The bytes given to the callback are only good until it returns: a download is tens of thousands of
/// packets a second, and copying each would be most of the work.</remarks>
public sealed class RawSocketCapture : IDisposable
{
    // Room for what arrives while the thread waits its turn; the usual 64 KB hold a millisecond of a download.
    private const int WaitingRoom = 4 * 1024 * 1024;

    private readonly IPAddress _address;
    private readonly Action<ReadOnlyMemory<byte>> _onPacket;
    private readonly Action<Exception> _onError;
    private Socket? _socket;
    private Thread? _thread;
    private volatile bool _running;

    public RawSocketCapture(IPAddress address, Action<ReadOnlyMemory<byte>> onPacket, Action<Exception> onError)
    {
        _address = address;
        _onPacket = onPacket;
        _onError = onError;
    }

    /// <summary>Begin capturing. Throws <see cref="SocketException"/> if the socket cannot be opened
    /// (most often: not running as administrator).</summary>
    public void Start()
    {
        _socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
        _socket.ReceiveBufferSize = WaitingRoom;
        _socket.Bind(new IPEndPoint(_address, 0));
        _socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
        // SIO_RCVALL: receive every packet on this interface, not just ones addressed to this socket.
        _socket.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(1), BitConverter.GetBytes(1));

        _running = true;
        _thread = new Thread(Loop) { IsBackground = true, Name = $"revenant-capture-{_address}" };
        _thread.Start();
    }

    private void Loop()
    {
        var buffer = new byte[65536];
        while (_running)
        {
            try
            {
                var read = _socket!.Receive(buffer, 0, buffer.Length, SocketFlags.None);
                if (read > 0)
                {
                    _onPacket(new ReadOnlyMemory<byte>(buffer, 0, read));
                }
            }
            catch (SocketException) when (!_running)
            {
                return; // closed during shutdown
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            catch (Exception ex)
            {
                _onError(ex);
                return;
            }
        }
    }

    public void Dispose()
    {
        _running = false;
        try
        {
            _socket?.Close();
        }
        catch (SocketException)
        {
            // closing a raw socket mid-receive can throw; nothing to do
        }

        _thread?.Join(TimeSpan.FromSeconds(2));
        _socket?.Dispose();
    }
}
