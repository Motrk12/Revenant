using System.Globalization;
using System.Text.Json.Serialization;

namespace Revenant.Agent.Configuration;

/// <summary>
/// How far the copy of the files that were already there has come. Sent to the server for its console
/// and written to status.json for the Revenant Agent window.
/// </summary>
public sealed record BackupStatus
{
    public const string Checking = "checking";
    public const string Copying = "copying";
    public const string Waiting = "waiting";
    public const string Done = "done";

    [JsonPropertyName("state")] public string State { get; init; } = Waiting;
    [JsonPropertyName("files_total")] public long FilesTotal { get; init; }
    [JsonPropertyName("files_stored")] public long FilesStored { get; init; }
    [JsonPropertyName("bytes_total")] public long BytesTotal { get; init; }
    [JsonPropertyName("bytes_stored")] public long BytesStored { get; init; }

    /// <summary>In use by another program, or the agent may not read them. Tried again later.</summary>
    [JsonPropertyName("unreadable")] public long Unreadable { get; init; }

    /// <summary>Only in the cloud (OneDrive): copying them would download them all.</summary>
    [JsonPropertyName("cloud_only")] public long CloudOnly { get; init; }

    /// <summary>What it is waiting for, in words; null when nothing is wrong.</summary>
    [JsonPropertyName("problem")] public string? Problem { get; init; }

    /// <summary>One or two sentences for a person.</summary>
    public string Describe()
    {
        var progress = $"{Count(FilesStored)} of {Files(FilesTotal)} copied ({Size(BytesStored)} of {Size(BytesTotal)})";
        var text = State switch
        {
            Checking => "Comparing your files with the backup…",
            Copying => progress + ".",
            Waiting when FilesTotal == 0 => "Not started yet.",
            Waiting => progress + ".",
            _ when FilesTotal == 0 => "The protected folders are empty.",
            _ when FilesStored >= FilesTotal => $"All {Files(FilesTotal)} are backed up ({Size(BytesTotal)}).",
            _ => $"{Count(FilesStored)} of {Files(FilesTotal)} are backed up.",
        };
        if (Problem is not null)
        {
            text += State == Done ? $" New changes are waiting: {Problem}." : $" Waiting: {Problem}.";
        }

        if (Unreadable > 0 && State != Checking)
        {
            text += $" {Files(Unreadable)} could not be read, probably open in a program; tried again later.";
        }

        if (CloudOnly > 0 && State != Checking)
        {
            text += $" {Files(CloudOnly)} only in the cloud are not included.";
        }

        return text;
    }

    private static string Count(long n) => n.ToString("N0", CultureInfo.InvariantCulture);

    private static string Files(long n) => n == 1 ? "1 file" : $"{Count(n)} files";

    private static string Size(long bytes) => bytes switch
    {
        >= 1L << 30 => (bytes / (double)(1L << 30)).ToString("0.0", CultureInfo.InvariantCulture) + " GB",
        >= 1L << 20 => (bytes / (double)(1L << 20)).ToString("0", CultureInfo.InvariantCulture) + " MB",
        _ => (bytes / 1024.0).ToString("0", CultureInfo.InvariantCulture) + " KB",
    };
}
