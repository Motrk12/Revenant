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

    /// <summary>This endpoint's numeric id once registered (0 until the backend assigns it).</summary>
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

    /// <summary>Behavioural feature window length.</summary>
    public int FeatureWindowSeconds { get; set; } = 10;

    /// <summary>When true, the agent only observes and never executes commands (safe dry-run).</summary>
    public bool SandboxMode { get; set; }

    /// <summary>Directory where events are buffered to disk while the backend is unreachable.</summary>
    public string SpoolDirectory { get; set; } = "spool";
}
