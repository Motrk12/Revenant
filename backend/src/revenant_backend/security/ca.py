"""Sign an agent's certificate request with the local CA, for endpoint enrollment.

The agent generates its own EC P-256 key pair and a CSR (the private key never leaves the endpoint).
The server, which alone holds ``ca.key``, signs the CSR into a client certificate — the same kind of
certificate ``infra/gen-certs/gen-certs.sh`` issues by hand: EC P-256, ``CA:FALSE``, key usage
``digitalSignature``, extended key usage ``clientAuth``. Only the public key is taken from the CSR;
the common name (the endpoint's identity) is set by the server, so an endpoint cannot choose to
impersonate another.
"""

import base64
import datetime
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# Match gen-certs: leaf certificates are valid for 397 days.
LEAF_DAYS = 397

# What a PC signs with its old key, followed by its new certificate request. Keep in step with
# Enroller.SignedByPreviousKey in the agent.
SAME_PC_PREFIX = b"revenant: this request comes from the same PC\n"


class EnrollmentError(RuntimeError):
    """The CSR could not be turned into a certificate (bad CSR, or no CA key on this machine)."""


def _authority_key_identifier(ca_cert: x509.Certificate) -> x509.AuthorityKeyIdentifier:
    try:
        ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        return x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)
    except x509.ExtensionNotFound:
        return x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key())


def sign_csr(
    csr_pem: str, common_name: str, ca_cert_path: Path, ca_key_path: Path
) -> tuple[str, str]:
    """Sign ``csr_pem`` as a client certificate with ``common_name``; return the certificate PEM and
    its serial number.

    Raises :class:`EnrollmentError` if the CA key is absent (enrollment runs only on the server that
    holds it) or the CSR is malformed or has an invalid self-signature.
    """
    if not ca_key_path.exists() or not ca_cert_path.exists():
        raise EnrollmentError("no CA key on this machine; enrollment runs on the server only")
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
    except ValueError as exc:
        raise EnrollmentError(f"not a valid certificate request: {exc}") from exc
    if not csr.is_signature_valid:
        raise EnrollmentError("the certificate request's signature is invalid")

    ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))  # a little clock skew
        .not_valid_after(now + datetime.timedelta(days=LEAF_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
        .add_extension(_authority_key_identifier(ca_cert), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return pem, serial_hex(certificate.serial_number)


def serial_hex(number: int) -> str:
    """A certificate's serial number as this server writes it, wherever it comes from."""
    return f"{number:X}"


def previous_connection(
    certificate_pem: str, signature: str, csr_pem: str, ca_cert_path: Path
) -> tuple[str, str] | None:
    """The name and serial number of the certificate a PC was connected with before, or None when it
    does not prove that.

    Anyone could send a certificate, it is not a secret. So the request also has to be signed with
    the key that belongs to it, and that never left the PC. An expired certificate is still proof of
    who is asking; one of another server's CA is not.
    """
    try:
        certificate = x509.load_pem_x509_certificate(certificate_pem.encode("utf-8"))
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
        certificate.verify_directly_issued_by(ca_cert)
        key = certificate.public_key()
        if not isinstance(key, ec.EllipticCurvePublicKey):
            return None
        key.verify(
            base64.b64decode(signature, validate=True),
            SAME_PC_PREFIX + csr_pem.encode("utf-8"), ec.ECDSA(hashes.SHA256()),
        )
        name = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except (ValueError, TypeError, IndexError, InvalidSignature):
        return None
    return str(name), serial_hex(certificate.serial_number)


def public_key_pem(private_key_path: Path) -> str:
    """The PEM public half of a private key file (used to hand the agent the signing public key)."""
    key = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
