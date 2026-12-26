using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Revenant.Agent.Tests;

/// <summary>Answers on this PC the way a test says, and keeps what it was asked.</summary>
internal sealed class PretendServer : IDisposable
{
    private readonly HttpListener _listener = new();
    private readonly Func<string, (int Status, string Body)> _answer;

    /// <param name="answer">From the path that was asked for to the answer.</param>
    public PretendServer(Func<string, (int Status, string Body)> answer)
    {
        _answer = answer;
        Url = $"http://localhost:{FreePort()}";
        _listener.Prefixes.Add(Url + "/");
        _listener.Start();
        _ = AnswerAsync();
    }

    public string Url { get; }

    public ConcurrentQueue<(string Path, string? Authorization, string Body)> Asked { get; } = new();

    private async Task AnswerAsync()
    {
        try
        {
            while (true)
            {
                var context = await _listener.GetContextAsync();
                var path = context.Request.Url!.AbsolutePath;
                using var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8);
                Asked.Enqueue((path, context.Request.Headers["Authorization"], await reader.ReadToEndAsync()));
                var (status, body) = _answer(path);
                context.Response.StatusCode = status;
                context.Response.ContentType = "application/json";
                context.Response.Close(Encoding.UTF8.GetBytes(body), willBlock: false);
            }
        }
        catch (Exception ex) when (ex is HttpListenerException or ObjectDisposedException)
        {
            // the test is over
        }
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    public void Dispose() => _listener.Close();
}
