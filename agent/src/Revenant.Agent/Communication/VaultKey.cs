using System.Security.Cryptography;
using System.Text;
using Revenant.Agent.Configuration;

namespace Revenant.Agent.Communication;

/// <summary>
/// This PC's key for the vault, good for nothing but adding versions of its own files. The server
/// replaces it in the answer to a report when it wants another one used, so it can change while files
/// are on their way.
/// </summary>
public sealed class VaultKey(AgentOptions options)
{
    private volatile string _current = options.VaultToken;

    public string Current => _current;

    /// <summary>How the server is told which key this is without the key being sent.</summary>
    public string Fingerprint =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(_current)))[..16].ToLowerInvariant();

    public void Replace(string key) => _current = key;
}
