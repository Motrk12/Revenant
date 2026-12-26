using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;

namespace Revenant.Agent.Enrollment;

/// <summary>Parsed <c>--enroll</c> command line.</summary>
public sealed record EnrollArgs(string Code, string Server, string ProtectedFolder)
{
    public const string DefaultProtectedFolder = @"C:\ProtectedData";

    /// <summary>Parse the arguments, or null when <c>--enroll</c> was not asked for.</summary>
    public static EnrollArgs? Parse(string[] args)
    {
        string? code = null, server = null, folder = null;
        for (var i = 0; i < args.Length; i++)
        {
            string Next() => i + 1 < args.Length
                ? args[++i]
                : throw new ArgumentException($"{args[i]} needs a value");
            switch (args[i])
            {
                case "--enroll": code = Next(); break;
                case "--server": server = Next(); break;
                case "--protected-folder": folder = Next(); break;
            }
        }

        if (code is null)
        {
            return null;
        }

        if (server is null)
        {
            throw new ArgumentException("--enroll also needs --server http://<server-ip>:8000");
        }

        return new EnrollArgs(code, server.TrimEnd('/'), folder ?? DefaultProtectedFolder);
    }
}

/// <summary>Runs enrollment against the server and writes the identity to <paramref name="installDir"/>.</summary>
public static class EnrollCommand
{
    /// <param name="installedExe">The agent the service on this PC runs, if there is one.</param>
    public static async Task<int> RunAsync(EnrollArgs args, string installDir, string? installedExe, TextWriter output)
    {
        output.WriteLine($"Revenant agent enrollment — asking {args.Server} for a certificate");
        var (csrPem, key) = Enroller.CreateRequest();
        try
        {
            Enroller.CheckThisPc(installDir, args.ProtectedFolder);
            var previous = PreviousInstallation.Find(installDir, installedExe);
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            using var content = new StringContent(
                Enroller.RequestBody(args.Code, csrPem, previous?.Prove(csrPem)), Encoding.UTF8, "application/json");
            using var response = await http.PostAsync($"{args.Server}/api/v1/enroll", content);
            var text = await response.Content.ReadAsStringAsync();
            if (!response.IsSuccessStatusCode)
            {
                output.WriteLine($"  enrollment was refused ({(int)response.StatusCode}): {Detail(text)}");
                output.WriteLine("  Ask the admin for a fresh code; each code works once and expires.");
                return 1;
            }

            var result = Enroller.ParseResult(text);
            Enroller.WriteBundle(installDir, key, result, args.ProtectedFolder, previous);
            output.WriteLine($"  enrolled as {result.CommonName}");
            if (result.Reconnected)
            {
                output.WriteLine("  the server knows this PC: its backups and its history go on");
            }

            output.WriteLine($"  backend {result.BackendUrl}   vault {result.VaultUrl}");
            output.WriteLine($"  wrote certs\\ and appsettings.json in {installDir}");
            if (result.Warning is not null)
            {
                output.WriteLine($"  WARNING: {result.Warning}");
            }

            output.WriteLine("  Done. Open RevenantAgent.exe to run it as a service, or start it here: .\\Revenant.Agent.exe");
            output.WriteLine(result.Reconnected && previous is not null
                ? "  Its mode and its protected folders are as they were."
                : "  It stays in Simulation mode until you switch to Active in RevenantAgent.exe.");
            return 0;
        }
        catch (HttpRequestException ex)
        {
            output.WriteLine($"  could not reach {args.Server}: {ex.Message}");
            output.WriteLine("  Check the management server's IP and that Revenant is running there.");
            return 1;
        }
        catch (TaskCanceledException)
        {
            output.WriteLine($"  {args.Server} did not answer. Check that Revenant is running there.");
            return 1;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            output.WriteLine($"  {ex.Message}");
            return 1;
        }
        finally
        {
            key.Dispose();
        }
    }

    private static string Detail(string body)
    {
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(body);
            return doc.RootElement.TryGetProperty("detail", out var d) ? d.ToString() : body;
        }
        catch (System.Text.Json.JsonException)
        {
            return body;
        }
    }
}
