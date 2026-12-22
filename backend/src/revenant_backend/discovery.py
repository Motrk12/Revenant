"""Lets an agent find the management server again after the server's LAN address changes.

Home routers hand the server a new address now and then, and an agent still dialling the old one
can no longer report. The agent broadcasts a short UDP question on its network; this answers with
the ports to dial and the fingerprint of the CA, so the agent only follows the server its own
certificate came from (another Revenant install on the same network has a different CA).

The answer is a hint, never a credential. Anyone on the network could answer instead; the agent
still authenticates the server over mutual TLS against its pinned CA, and still verifies every
command's Ed25519 signature, so a forged answer can at most point it at a server it then refuses.
"""

import hashlib
import json
import logging
import socket
import ssl
import threading
import time
from pathlib import Path

from revenant_backend.config import Settings

logger = logging.getLogger(__name__)

DISCOVERY_PORT = 8444
QUESTION = b"revenant-discover/1"

# At most this many answers per window, whoever asks: enough for every PC on a home network to
# look at once, too few for the responder to be useful for flooding someone else.
MAX_ANSWERS = 20
WINDOW_SECONDS = 10.0


def ca_fingerprint(ca_cert_path: Path) -> str:
    """SHA-256 of the CA certificate's DER bytes, lowercase hex: what the agent compares."""
    der = ssl.PEM_cert_to_DER_cert(Path(ca_cert_path).read_text(encoding="ascii"))
    return hashlib.sha256(der).hexdigest()


def answer(question: bytes, settings: Settings, fingerprint: str) -> bytes | None:
    """The reply to one datagram, or None when it is not a discovery question."""
    if question.strip() != QUESTION:
        return None
    return json.dumps(
        {
            "service": "revenant",
            "version": 1,
            "agent_api_port": settings.agent_api_port,
            "vault_port": settings.vault_port,
            "console_port": settings.console_port,
            "ca_sha256": fingerprint,
        },
        separators=(",", ":"),
    ).encode()


class RateLimit:
    def __init__(
        self, limit: int = MAX_ANSWERS, window: float = WINDOW_SECONDS, clock=time.monotonic
    ):
        self._limit = limit
        self._window = window
        self._clock = clock
        self._sent: list[float] = []

    def allow(self) -> bool:
        now = self._clock()
        self._sent = [t for t in self._sent if now - t < self._window]
        if len(self._sent) >= self._limit:
            return False
        self._sent.append(now)
        return True


class DiscoveryResponder:
    """Answers discovery questions on a background thread until stopped."""

    def __init__(self, settings: Settings, host: str = "0.0.0.0", port: int = DISCOVERY_PORT):  # noqa: S104
        self._settings = settings
        self._fingerprint = ca_fingerprint(settings.ca_cert_path)
        self._limit = RateLimit()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((host, port))
        self._sock.settimeout(1.0)
        self._stopped = threading.Event()
        self._thread = threading.Thread(target=self._serve, name="revenant-discovery", daemon=True)

    @property
    def port(self) -> int:
        return self._sock.getsockname()[1]

    def start(self) -> "DiscoveryResponder":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stopped.set()
        self._thread.join(timeout=3)
        self._sock.close()

    def _serve(self) -> None:
        while not self._stopped.is_set():
            try:
                question, sender = self._sock.recvfrom(512)
            except TimeoutError:
                continue
            except OSError:
                if self._stopped.is_set():
                    return
                continue  # Windows reports an earlier reply's ICMP "port unreachable" here
            reply = answer(question, self._settings, self._fingerprint)
            if reply is None or not self._limit.allow():
                continue
            try:
                self._sock.sendto(reply, sender)
            except OSError as exc:
                logger.debug("discovery reply to %s failed: %s", sender, exc)
