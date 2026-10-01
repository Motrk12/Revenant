using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;
using Revenant.Agent.Security;
using Xunit;

namespace Revenant.Agent.Tests;

public class SignedCommandVerifierTests
{
    // Canonical JSON exactly as the backend produces it (sorted keys, no whitespace).
    private const string CanonicalBody =
        "{\"args\":{},\"endpoint_id\":1,\"issued_at\":\"2026-01-01T00:00:00+00:00\"," +
        "\"kind\":\"terminate\",\"nonce\":\"abc123\",\"target\":\"pid:4321\"}";

    private static (SignedCommandVerifier verifier, Ed25519PrivateKeyParameters priv) NewKeypair()
    {
        var gen = new Ed25519KeyPairGenerator();
        gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var pair = gen.GenerateKeyPair();
        var pub = (Ed25519PublicKeyParameters)pair.Public;

        var sw = new StringWriter();
        new PemWriter(sw).WriteObject(pub);
        return (SignedCommandVerifier.FromPem(sw.ToString()), (Ed25519PrivateKeyParameters)pair.Private);
    }

    private static (string payloadB64, string sigB64) Sign(AsymmetricKeyParameter priv, string body)
    {
        var bytes = Encoding.UTF8.GetBytes(body);
        var signer = new Ed25519Signer();
        signer.Init(true, priv);
        signer.BlockUpdate(bytes, 0, bytes.Length);
        return (Convert.ToBase64String(bytes), Convert.ToBase64String(signer.GenerateSignature()));
    }

    [Fact]
    public void AcceptsAndDecodesAValidlySignedCommand()
    {
        var (verifier, priv) = NewKeypair();
        var (payload, sig) = Sign(priv, CanonicalBody);

        var command = verifier.Verify(payload, sig);

        Assert.Equal("terminate", command.Kind);
        Assert.Equal("pid:4321", command.Target);
        Assert.Equal(1, command.EndpointId);
        Assert.Equal("abc123", command.Nonce);
    }

    [Fact]
    public void RejectsATamperedPayload()
    {
        var (verifier, priv) = NewKeypair();
        var (payload, sig) = Sign(priv, CanonicalBody);
        // Flip the command from terminate to delete after signing.
        var tampered = Convert.ToBase64String(
            Encoding.UTF8.GetBytes(CanonicalBody.Replace("terminate", "delete")));

        Assert.Throws<SignatureVerificationException>(() => verifier.Verify(tampered, sig));
    }

    [Fact]
    public void RejectsASignatureFromADifferentKey()
    {
        var (verifier, _) = NewKeypair();
        var (_, attackerPriv) = NewKeypair();
        var (payload, sig) = Sign(attackerPriv, CanonicalBody);

        Assert.Throws<SignatureVerificationException>(() => verifier.Verify(payload, sig));
    }

    [Fact]
    public void RejectsMalformedBase64()
    {
        var (verifier, _) = NewKeypair();
        Assert.Throws<SignatureVerificationException>(() => verifier.Verify("not base64!!", "also!!"));
    }
}
