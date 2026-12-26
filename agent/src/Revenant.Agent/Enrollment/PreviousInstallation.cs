using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Revenant.Agent.Configuration;

namespace Revenant.Agent.Enrollment;

/// <summary>
/// The agent this PC was connected with before. When the server recognises the PC, its history and its
/// backups go on, so the new installation goes on from here as well: with the same folders and the same
/// mode, and without copying every file again.
/// </summary>
public sealed class PreviousInstallation
{
    // The list of stored files, and the orders that were carried out or seen: without them the agent
    // sends every file again, or carries out twice an order whose answer was lost. The folders that were
    // protected before, whose files can still be restored, and whether this PC is isolated.
    private static readonly string[] WorthKeeping =
        ["stored-files.jsonl", "done-commands.json", "seen-commands.json", "protected-folders.json", "isolated.json"];

    private PreviousInstallation(string folder, string? settings)
    {
        Folder = folder;
        Settings = settings;
    }

    public string Folder { get; }

    /// <summary>Its appsettings.json, read before anything is replaced; null when there is none.</summary>
    public string? Settings { get; }

    /// <summary>
    /// Look in the folder that is being connected, then in the one the installed service runs from. A
    /// folder counts when it has a certificate whose key can still be used.
    /// </summary>
    public static PreviousInstallation? Find(string installDir, string? installedExe)
    {
        var installed = installedExe is null ? null : Path.GetDirectoryName(Path.GetFullPath(installedExe));
        foreach (var folder in new[] { Path.GetFullPath(installDir), installed })
        {
            if (folder is null)
            {
                continue;
            }

            using var certificate = Certificate(folder);
            using var key = certificate?.GetECDsaPrivateKey();
            if (key is not null)
            {
                var settings = Path.Combine(folder, "appsettings.json");
                return new PreviousInstallation(folder, File.Exists(settings) ? File.ReadAllText(settings) : null);
            }
        }

        return null;
    }

    /// <summary>Shows the server that this request comes from the PC it knows; null when it cannot.</summary>
    public PreviousConnection? Prove(string csrPem)
    {
        using var certificate = Certificate(Folder);
        using var key = certificate?.GetECDsaPrivateKey();
        return key is null
            ? null
            : new PreviousConnection
            {
                Certificate = certificate!.ExportCertificatePem(),
                Signature = Enroller.SignedByPreviousKey(key, csrPem),
            };
    }

    /// <summary>
    /// Copy what saves work into the new folder, once the old agent has stopped. None of it is worth
    /// failing for: the agent then only does something again that was done before.
    /// </summary>
    public void CarryOver(string installDir)
    {
        if (string.Equals(Path.TrimEndingDirectorySeparator(Folder),
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(installDir)), StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        foreach (var name in WorthKeeping)
        {
            Copy(Path.Combine(Folder, name), Path.Combine(installDir, name));
        }

        // The reports that wait. The kept settings name the same folder, seen from the new place.
        var spool = AgentSettingsFile.Parse(Settings).SpoolDirectory;
        string from = Path.GetFullPath(spool, Folder), to = Path.GetFullPath(spool, Path.GetFullPath(installDir));
        if (!Directory.Exists(from) || from.Equals(to, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(to);
            foreach (var report in Directory.EnumerateFiles(from, "*.json"))
            {
                Copy(report, Path.Combine(to, Path.GetFileName(report)));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // they stay where they are
        }
    }

    private static void Copy(string from, string to)
    {
        try
        {
            if (File.Exists(from))
            {
                File.Copy(from, to, overwrite: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // see CarryOver
        }
    }

    private static X509Certificate2? Certificate(string folder)
    {
        try
        {
            var file = Path.Combine(folder, "certs", "agent.pfx");
            return File.Exists(file) ? new X509Certificate2(file, "", X509KeyStorageFlags.EphemeralKeySet) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            return null;
        }
    }
}
