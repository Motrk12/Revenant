using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;

namespace Revenant.Agent.Security;

/// <summary>
/// Verifies the backend's Ed25519 signature on a command before the agent will act on it. The backend
/// signs the canonical JSON bytes and sends them base64 in <c>signed_payload</c> with the detached
/// <c>signature</c>; the agent verifies the signature over those exact bytes, then decodes them.
/// This is the agent's only trust anchor for commands — an unsigned or altered command is rejected.
/// </summary>
public sealed class SignedCommandVerifier
{
    private readonly Ed25519PublicKeyParameters _publicKey;

    public SignedCommandVerifier(Ed25519PublicKeyParameters publicKey) => _publicKey = publicKey;

    public static SignedCommandVerifier FromPemFile(string path)
    {
        using var reader = new StreamReader(path);
        return FromPem(reader.ReadToEnd());
    }

    public static SignedCommandVerifier FromPem(string pem)
    {
        using var reader = new StringReader(pem);
        // For a "PUBLIC KEY" (SubjectPublicKeyInfo) PEM, PemReader returns the key parameters.
        var key = new PemReader(reader).ReadObject() as Ed25519PublicKeyParameters;
        return new SignedCommandVerifier(
            key ?? throw new ArgumentException("not an Ed25519 public key", nameof(pem)));
    }

    /// <summary>Verify and decode a command; throws <see cref="SignatureVerificationException"/>.</summary>
    public VerifiedCommand Verify(string signedPayloadBase64, string signatureBase64)
    {
        byte[] payload, signature;
        try
        {
            payload = Convert.FromBase64String(signedPayloadBase64);
            signature = Convert.FromBase64String(signatureBase64);
        }
        catch (FormatException)
        {
            throw new SignatureVerificationException("malformed base64 in signed command");
        }

        var verifier = new Ed25519Signer();
        verifier.Init(false, _publicKey);
        verifier.BlockUpdate(payload, 0, payload.Length);
        if (!verifier.VerifySignature(signature))
        {
            throw new SignatureVerificationException("command signature does not verify");
        }

        return Decode(payload);
    }

    private static VerifiedCommand Decode(byte[] payload)
    {
        using var doc = JsonDocument.Parse(payload);
        var root = doc.RootElement;
        return new VerifiedCommand(
            EndpointId: root.GetProperty("endpoint_id").GetInt32(),
            Kind: root.GetProperty("kind").GetString() ?? "",
            Target: root.GetProperty("target").GetString() ?? "",
            Nonce: root.GetProperty("nonce").GetString() ?? "",
            IssuedAt: root.GetProperty("issued_at").GetString() ?? "",
            Args: root.TryGetProperty("args", out var args) ? args.Clone() : default);
    }
}
