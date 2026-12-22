"""Throwaway Revenant server for the experiments: vault over TLS and the agent API over mutual TLS, on
loopback, with its own CA, signing key, tokens and SQLite database. It never touches infra/certs or
the real data folder.

  python stack.py <run folder> [lifetime in seconds] [default|old|journal]
"""

import datetime as dt
import ipaddress
import json
import os
import secrets
import sys
import threading
import time
from pathlib import Path

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

API_PORT, VAULT_PORT, CONSOLE_PORT = map(int, os.environ.get("PORTS", "8453,8111,8011").split(","))
PEM = serialization.Encoding.PEM


def key_pem(key):
    return key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def x509_name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn="Experiment CA"):
    now, key = dt.datetime.now(dt.UTC), ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(x509_name(cn)).issuer_name(x509_name(cn))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return key, cert


def issue(ca_key, ca_cert, cn, usage, folder, stem, san=None):
    now, key = dt.datetime.now(dt.UTC), ec.generate_private_key(ec.SECP256R1())
    b = (x509.CertificateBuilder().subject_name(x509_name(cn)).issuer_name(ca_cert.subject)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=2))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    cert = b.sign(ca_key, hashes.SHA256())
    (folder / f"{stem}.crt").write_bytes(cert.public_bytes(PEM))
    (folder / f"{stem}.key").write_bytes(key_pem(key))
    return key, cert


def main(run: Path, lifetime: float, journal: str = "default"):
    pki = run / "pki"
    pki.mkdir(parents=True)
    ca_key, ca = make_ca()
    (pki / "ca.crt").write_bytes(ca.public_bytes(PEM))
    (pki / "ca.key").write_bytes(key_pem(ca_key))
    issue(ca_key, ca, "revenant-backend", ExtendedKeyUsageOID.SERVER_AUTH, pki, "backend",
          [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
    signing = ed25519.Ed25519PrivateKey.generate()
    (pki / "sign.key").write_bytes(key_pem(signing))
    (pki / "sign.pub").write_bytes(signing.public_key().public_bytes(PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    tokens = {k: secrets.token_urlsafe(24) for k in ("agent", "backend", "operator")}
    (run / "tokens.json").write_text(json.dumps(tokens))

    from revenant_backend import db
    from revenant_backend.config import Settings
    from revenant_backend.main import create_app
    from revenant_backend.models import Base
    from revenant_backend.security.mtls import build_server_ssl_context
    from revenant_backend.security.uvicorn_tls import protocol_class
    from revenant_vault.config import Settings as VaultSettings
    from revenant_vault.main import create_app as create_vault

    # Every threshold and limit is the product's default; only addresses and secrets differ.
    settings = Settings(
        _env_file=None, database_url=f"sqlite:///{(run / 'experiment.db').as_posix()}",
        vault_url=f"https://127.0.0.1:{VAULT_PORT}", vault_backend_token=tokens["backend"],
        vault_agent_token=tokens["agent"], operator_token=tokens["operator"],
        signing_key_path=pki / "sign.key", tls_cert_path=pki / "backend.crt", tls_key_path=pki / "backend.key",
        ca_cert_path=pki / "ca.crt", ca_key_path=pki / "ca.key", dev_trust_cn_header=False, llm_enabled=False,
    )
    # Two applications with nothing shared in memory, like the two processes of a real installation:
    # what the operator switches in the console reaches the agent API through the database only.
    agent_api, console = create_app(settings), create_app(settings)
    engine = db.get_engine()
    # For the before/after comparison. "old" is the server before both corrections: SQLite's rollback
    # journal, and the long-poll's queries and commits on the event loop. "journal" undoes only the first.
    if journal in ("old", "journal"):
        from sqlalchemy import event

        @event.listens_for(engine, "connect")
        def _old(connection, _record):
            connection.execute("PRAGMA journal_mode=DELETE")
            connection.execute("PRAGMA busy_timeout=5000")
        engine.dispose()
    if journal == "old":
        from revenant_backend.routers import agent as routes
        pool, inline = routes.run_in_threadpool, []

        async def _inline(f, *a, **k):
            if f.__name__ != "check":  # ingest already ran on a worker thread
                return await pool(f, *a, **k)
            if not inline:
                inline.append(print("long-poll runs on the event loop, as before the fix", flush=True))
            return f(*a, **k)
        routes.run_in_threadpool = _inline
    Base.metadata.create_all(db.get_engine())
    vault = create_vault(VaultSettings(_env_file=None, data_dir=run / "vault", agent_token=tokens["agent"], backend_token=tokens["backend"]))
    if os.environ.get("CAPTURE"):  # keep every sample the models were asked to judge, with its verdict
        for app in (agent_api,):
            host, judge, sink = app.state.inference_host, app.state.inference_host.classify, open(os.environ["CAPTURE"], "a")

            def classify(kind, values, _judge=judge, _sink=sink):
                result = _judge(kind, values)
                _sink.write(json.dumps({"t": time.time(), "kind": kind, "values": values, "score": result and float(result["score"])}) + "\n")
                _sink.flush()
                return result
            host.classify = classify
    context = build_server_ssl_context(settings)
    servers = [
        uvicorn.Server(uvicorn.Config(vault, host="127.0.0.1", port=VAULT_PORT, log_level="warning",
                                      ssl_certfile=str(pki / "backend.crt"), ssl_keyfile=str(pki / "backend.key"))),
        uvicorn.Server(uvicorn.Config(agent_api, host="127.0.0.1", port=API_PORT, log_level="warning",
                                      ssl_context_factory=lambda _c, _d: context, http=protocol_class())),
        uvicorn.Server(uvicorn.Config(console, host="127.0.0.1", port=CONSOLE_PORT, log_level="warning")),
    ]
    for s in servers:
        threading.Thread(target=s.run, daemon=True).start()
    while not all(s.started for s in servers):
        time.sleep(0.1)
    (run / "ready").write_text("ok")
    print("stack up", flush=True)
    end = time.time() + lifetime
    while time.time() < end and not (run / "stop").exists():
        time.sleep(0.5)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), float(sys.argv[2]) if len(sys.argv) > 2 else 7200, *sys.argv[3:4])
