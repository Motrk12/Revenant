"""Run the backend with the mutual-TLS listener the agent connects to.

`uvicorn revenant_backend.main:app` serves plain HTTP, which is right for local development and for
the dashboard behind it, but it is not what the agent talks to. The agent presents a client
certificate, and the handshake itself is the authentication boundary: a peer without a certificate
our own CA signed must be refused before any application code runs.

    python -m revenant_backend.serve            # https://0.0.0.0:8443, client cert required

This refuses to start with `dev_trust_cn_header` enabled. That setting lets any caller claim an
endpoint identity with an `X-Client-Cert-CN` header, which is a reasonable development affordance on
127.0.0.1 and a complete bypass of this listener on a LAN — having both on at once would mean
serving mutual TLS while accepting an unauthenticated header beside it.
"""

import argparse
import sys

import uvicorn

from revenant_backend.config import Settings, get_settings
from revenant_backend.discovery import DiscoveryResponder
from revenant_backend.main import create_app
from revenant_backend.security.mtls import build_server_ssl_context
from revenant_backend.security.uvicorn_tls import protocol_class

DEFAULT_PORT = 8443


def check_settings(settings: Settings) -> list[str]:
    """Reasons this configuration must not be served to a network.

    An empty list means it is safe to start.
    """
    problems = []
    if settings.dev_trust_cn_header:
        problems.append(
            "REVENANT_DEV_TRUST_CN_HEADER is enabled: any caller could claim an endpoint identity "
            "with an X-Client-Cert-CN header, bypassing the client certificate entirely. "
            "Set it to false before serving the agent API."
        )
    if not settings.database_url:
        problems.append(
            "REVENANT_DATABASE_URL is not set: the backend would accept agent traffic and "
            "be unable to record any of it."
        )
    if not settings.vault_url:
        problems.append(
            "REVENANT_VAULT_URL is not set: detection and response would work, but recovery — the "
            "point of the system — would never run."
        )
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="0.0.0.0")  # noqa: S104 — the agent is on another machine
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument(
        "--allow-insecure", action="store_true",
        help="start even if the configuration checks fail (local experiments only)",
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    problems = check_settings(settings)
    if problems:
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        if not args.allow_insecure:
            print("\nrefusing to start; pass --allow-insecure to override", file=sys.stderr)
            return 2
        print("\n--allow-insecure given: starting anyway", file=sys.stderr)

    # Raises FileNotFoundError naming the missing file if the PKI has not been generated.
    context = build_server_ssl_context(settings)

    print(f"mutual TLS listener on https://{args.host}:{args.port}")
    print(f"  server cert : {settings.tls_cert_path}")
    print(f"  trusted CA  : {settings.ca_cert_path}")
    print("                (only certificates this CA signed are accepted)")
    print("  client cert : REQUIRED — a peer without one cannot complete the handshake")

    # Agents that lose the server after its address changes ask for it on the LAN (discovery.py).
    responder = None
    try:
        responder = DiscoveryResponder(settings).start()
        print(f"  discovery   : answering on UDP {responder.port} (agents re-find this server)")
    except OSError as exc:
        print(f"  discovery   : off ({exc}); agents keep the address they enrolled with",
              file=sys.stderr)

    # ssl_context_factory hands uvicorn the context mtls.py built, instead of letting it derive one
    # from file paths. That keeps CERT_REQUIRED and the minimum TLS version defined in exactly one
    # place; setting config.ssl afterwards would be overwritten by Config.load().
    config = uvicorn.Config(
        create_app(settings.model_copy(update={"run_caretaker": True})),
        host=args.host,
        port=args.port,
        log_level="info",
        ssl_context_factory=lambda _config, _default: context,
        # uvicorn does not implement the ASGI TLS extension, so without this the handshake succeeds
        # and every route then answers 403: nothing carries the verified identity into the app.
        http=protocol_class(),
    )
    try:
        uvicorn.Server(config).run()
    finally:
        if responder is not None:
            responder.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
