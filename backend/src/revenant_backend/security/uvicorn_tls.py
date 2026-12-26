"""Expose the verified client certificate to the application, which uvicorn does not do.

`AgentIdentityMiddleware` reads the peer's common name from the ASGI **TLS extension**
(``scope["extensions"]["tls"]``). That extension is optional in the ASGI spec and **uvicorn does not
implement it** — so under uvicorn the middleware finds nothing, `require_agent` raises 403, and the
only identity path that ever worked was the development `X-Client-Cert-CN` header.

The effect is worth stating plainly, because it is easy to misread the system as secure: the mutual
TLS handshake really does reject a peer without a CA-signed certificate, so the boundary holds. But
a *legitimate* agent completing that handshake would then be refused by every route, because nothing
carried its identity from the TLS layer into the application.

This module closes that gap. It wraps whichever HTTP protocol class uvicorn would use, reads the
peer certificate from the transport once per connection, and populates the TLS extension on each
request scope. The certificate has already been verified by the SSL layer (`CERT_REQUIRED` against
our own CA, see `mtls.build_server_ssl_context`) — this only makes an established fact visible.
"""

from typing import Any

from revenant_backend.security.ca import serial_hex
from revenant_backend.security.mtls import common_name


def _tls_extension(peer_cert: dict[str, Any] | None) -> dict[str, Any] | None:
    """Build the ASGI TLS extension payload from a verified peer certificate."""
    if not peer_cert:
        return None
    subject = peer_cert.get("subject")
    cn = common_name(subject)
    if cn is None:
        return None
    return {
        "client_cert_name": cn,
        "client_cert_chain": subject,
        "client_cert_serial": serial_hex(int(peer_cert["serialNumber"], 16)),
        # The SSL layer only hands us a peer certificate it has already validated against the CA,
        # so by the time this runs the certificate is verified by definition.
        "client_cert_error": None,
    }


def with_client_certificate(base_protocol_class: type) -> type:
    """Return a subclass of `base_protocol_class` that fills in the ASGI TLS extension.

    Works for either of uvicorn's HTTP implementations: both store the transport in
    `connection_made` and assign the request scope to `self.scope`, so intercepting that assignment
    is enough and no protocol internals are copied.
    """

    class _ClientCertificateProtocol(base_protocol_class):  # type: ignore[misc, valid-type]
        def connection_made(self, transport) -> None:  # type: ignore[no-untyped-def]
            ssl_object = transport.get_extra_info("ssl_object")
            # getpeercert() returns {} when the peer sent no certificate, None before the handshake.
            self._peer_cert = ssl_object.getpeercert() if ssl_object is not None else None
            super().connection_made(transport)

        @property
        def scope(self):  # type: ignore[no-untyped-def]
            return self.__dict__.get("_scope")

        @scope.setter
        def scope(self, value) -> None:  # type: ignore[no-untyped-def]
            if value is not None:
                tls = _tls_extension(getattr(self, "_peer_cert", None))
                if tls is not None:
                    value.setdefault("extensions", {})["tls"] = tls
            self.__dict__["_scope"] = value

    _ClientCertificateProtocol.__name__ = f"ClientCertificate{base_protocol_class.__name__}"
    return _ClientCertificateProtocol


def protocol_class() -> type:
    """The HTTP protocol class to hand uvicorn, wrapping whichever one it would have chosen."""
    from uvicorn.config import HTTP_PROTOCOLS
    from uvicorn.importer import import_from_string

    return with_client_certificate(import_from_string(HTTP_PROTOCOLS["auto"]))
