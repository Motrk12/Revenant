"""Mutual-TLS enforcement and agent identity.

Two responsibilities:

1. ``build_server_ssl_context`` builds the SSL context uvicorn serves the agent API with. It
   requires a client certificate (``CERT_REQUIRED``) signed by our local CA, so the TLS handshake
   itself is the authentication boundary: a peer without a CA-issued client cert cannot connect at
   all. This is what satisfies "all agent<->backend traffic is mutual TLS".

2. ``AgentIdentityMiddleware`` makes the client-certificate common name available to endpoints as
   ``request.state.agent_cn``, and its serial number as ``request.state.agent_serial``, so a
   connection maps to a specific endpoint row. It reads them from the ASGI TLS extension when the
   server provides one; when TLS is terminated in front (or off, for local dev on 127.0.0.1) it can
   trust ``X-Client-Cert-CN`` and ``X-Client-Cert-Serial`` headers, but only when
   ``settings.dev_trust_cn_header`` is explicitly enabled — never in deployment.
"""

import ssl
from pathlib import Path

from starlette.types import ASGIApp, Receive, Scope, Send

from revenant_backend.config import Settings

DEV_CN_HEADER = b"x-client-cert-cn"
DEV_SERIAL_HEADER = b"x-client-cert-serial"


def build_server_ssl_context(settings: Settings) -> ssl.SSLContext:
    for path in (settings.tls_cert_path, settings.tls_key_path, settings.ca_cert_path):
        if not Path(path).exists():
            raise FileNotFoundError(f"missing TLS material: {path} (run gen-certs)")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(
        certfile=str(settings.tls_cert_path), keyfile=str(settings.tls_key_path)
    )
    context.load_verify_locations(cafile=str(settings.ca_cert_path))
    context.verify_mode = ssl.CERT_REQUIRED  # reject any client without a CA-signed certificate
    return context


def common_name(subject) -> str | None:
    """Pull the CN out of a peer-certificate subject as produced by ssl.getpeercert()."""
    for rdn in subject or ():
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


class AgentIdentityMiddleware:
    def __init__(self, app: ASGIApp, settings: Settings):
        self.app = app
        self.settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        cn: str | None = None
        serial: str | None = None
        tls = scope.get("extensions", {}).get("tls") if scope.get("extensions") else None
        if tls:
            cn = tls.get("client_cert_name") or common_name(tls.get("client_cert_chain"))
            serial = tls.get("client_cert_serial")
        if cn is None and self.settings.dev_trust_cn_header:
            headers = dict(scope.get("headers") or [])
            raw = headers.get(DEV_CN_HEADER)
            if raw:
                cn = raw.decode("latin-1")
                serial = headers.get(DEV_SERIAL_HEADER, b"").decode("latin-1") or None

        state = scope.setdefault("state", {})
        state["agent_cn"] = cn
        state["agent_serial"] = serial
        await self.app(scope, receive, send)
