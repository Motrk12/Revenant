using Microsoft.Win32;

namespace Revenant.Agent.Configuration;

/// <summary>The agent that is installed on this PC as a Windows service, wherever its folder is.</summary>
public static class InstalledAgent
{
    public const string ServiceName = "RevenantAgent";

    /// <summary>The program the installed service runs, or null when there is no service.</summary>
    public static string? Exe()
    {
        using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{ServiceName}");
        return (key?.GetValue("ImagePath") as string)?.Trim().Trim('"') is { Length: > 0 } image ? image : null;
    }
}
