"""Run the vault, over TLS whenever another machine can reach it.

    python -m revenant_vault.serve --host 0.0.0.0 --port 8100   # needs REVENANT_VAULT_TLS_CERT/KEY
    python -m revenant_vault.serve                                # 127.0.0.1, plain HTTP is fine

What an agent pushes here is the content of the files it protects, so it must not cross the network
in the clear. With a certificate and key configured the vault serves HTTPS with the management
server's certificate, which agents check against their pinned CA exactly as they check the agent
API. Without them it only agrees to listen on this machine's loopback address.
"""

import argparse
import ipaddress
import sys

import uvicorn

from revenant_vault.config import Settings, get_settings

DEFAULT_PORT = 8100


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def tls_problem(settings: Settings, host: str) -> str | None:
    """Why the vault must not start on ``host`` with these settings, or None when it may."""
    cert, key = settings.tls_cert, settings.tls_key
    if (cert is None) != (key is None):
        return "set both REVENANT_VAULT_TLS_CERT and REVENANT_VAULT_TLS_KEY, or neither"
    if cert is not None and key is not None:
        missing = [str(p) for p in (cert, key) if not p.exists()]
        return f"missing TLS material: {', '.join(missing)} (run gen-certs)" if missing else None
    if not is_loopback(host):
        return (
            f"refusing to serve file contents over plain HTTP on {host}: set "
            "REVENANT_VAULT_TLS_CERT and REVENANT_VAULT_TLS_KEY to the backend certificate and key "
            "(infra/certs/backend)"
        )
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args(argv)

    settings = get_settings()
    problem = tls_problem(settings, args.host)
    if problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2

    tls = {}
    if settings.tls_cert is not None and settings.tls_key is not None:
        tls = {"ssl_certfile": str(settings.tls_cert), "ssl_keyfile": str(settings.tls_key)}
    scheme = "https" if tls else "http"
    print(f"vault on {scheme}://{args.host}:{args.port}")
    uvicorn.run("revenant_vault.main:app", host=args.host, port=args.port, log_level="info", **tls)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
