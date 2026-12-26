namespace Revenant.Agent.Configuration;

/// <summary>Agent configuration, bound from the "Agent" section of appsettings.json.</summary>
public sealed class AgentOptions
{
    public const string Section = "Agent";

    /// <summary>Folders whose files are monitored and versioned before change.</summary>
    public string[] ProtectedFolders { get; set; } = [];

    /// <summary>Base URL of the backend's agent API (mutual TLS), e.g. https://192.168.1.20:8443. </summary>
    public string BackendUrl { get; set; } = "https://localhost:8443";

    /// <summary>Base URL of the vault (write-only push), e.g. https://192.168.1.20:8100.</summary>
    public string VaultUrl { get; set; } = "https://localhost:8100";

    /// <summary>The folder of a management server that runs on this same PC, as that server named it: it
    /// holds the backups, so it is not backed up itself. Empty when the server is another machine.</summary>
    public string ServerDataFolder { get; set; } = "";

    /// <summary>
    /// Endpoint id to file vault versions under until the backend assigns one; the agent adopts the
    /// id from the backend's first reply, so this normally stays 0.
    /// </summary>
    public int EndpointId { get; set; }

    // PKI: the agent's client certificate (PFX) for mTLS, and the backend's Ed25519 public key (PEM).
    public string ClientCertPath { get; set; } = "certs/agent.pfx";
    public string ClientCertPassword { get; set; } = "";
    public string CaCertPath { get; set; } = "certs/ca.crt";
    public string CommandPublicKeyPath { get; set; } = "certs/command-signing.pub";

    /// <summary>Vault write-only token for this agent.</summary>
    public string VaultToken { get; set; } = "";

    /// <summary>How often batched events are flushed to the backend.</summary>
    public int BatchIntervalSeconds { get; set; } = 5;

    /// <summary>When true, the agent only observes and never executes commands (safe dry-run).</summary>
    public bool SandboxMode { get; set; }

    /// <summary>
    /// When true, the agent captures this PC's own network flows and sends them to the model for
    /// intrusion detection. Needs administrator rights (a raw socket); off by default. Captured
    /// traffic never leaves the machine as traffic — only the model's numeric flow features do.
    /// </summary>
    public bool CaptureNetwork { get; set; }

    /// <summary>Directory where events are buffered to disk while the backend is unreachable.</summary>
    public string SpoolDirectory { get; set; } = "spool";

    /// <summary>How much room the waiting reports may take before the oldest ones are shortened.</summary>
    public int SpoolLimitMegabytes { get; set; } = 200;
}
