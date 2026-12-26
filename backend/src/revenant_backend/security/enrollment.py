"""One-time enrollment codes: how a new endpoint is granted a certificate without a USB stick.

The admin, on the server, creates a short-lived code. The endpoint presents it once, with a signing
request, and receives its own CA-signed certificate and the vault token. Codes live in memory, like
sessions, so a restart clears any that are still pending — the safe direction. A code is single-use
and tied to the certificate common name the admin chose, so the endpoint cannot pick its identity.
"""

import secrets
import threading
import time
from dataclasses import dataclass, field


def _normalise(code: str) -> str:
    return "".join(ch for ch in code.lower() if ch.isalnum())


@dataclass
class EnrollmentCode:
    id: str
    code: str
    common_name: str
    label: str
    expires_at: float
    used_at: float | None = None
    endpoint_id: int | None = None  # for a PC that is known already

    def state(self, now: float) -> str:
        if self.used_at is not None:
            return "used"
        return "active" if now < self.expires_at else "expired"


@dataclass
class EnrollmentCodes:
    """Pending one-time codes, in memory. Thread-safe: the dashboard and agents hit it at once."""

    ttl_seconds: float
    _codes: dict[str, EnrollmentCode] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def create(
        self, common_name: str, label: str, endpoint_id: int | None = None
    ) -> EnrollmentCode:
        # Grouped for legibility when typed on another machine; still 40 bits of entropy.
        code = "-".join(secrets.token_hex(2) for _ in range(3))
        entry = EnrollmentCode(
            id=secrets.token_urlsafe(8), code=code, common_name=common_name,
            label=label, expires_at=time.monotonic() + self.ttl_seconds,
            endpoint_id=endpoint_id,
        )
        with self._lock:
            self._codes[entry.id] = entry
        return entry

    def redeem(self, code: str) -> EnrollmentCode | None:
        """Return the matching active code and mark it used, or None if unusable.

        A code is read off one screen and typed on another, so case, spaces and the dashes
        between groups do not matter: "A1B2 c3d4-E5F6" redeems "a1b2-c3d4-e5f6".
        """
        typed = _normalise(code)
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            for entry in self._codes.values():
                if entry.used_at is None and secrets.compare_digest(_normalise(entry.code), typed):
                    entry.used_at = now
                    return entry
            return None

    def list(self) -> list[EnrollmentCode]:
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            return sorted(self._codes.values(), key=lambda c: c.expires_at, reverse=True)

    def revoke(self, code_id: str) -> bool:
        with self._lock:
            return self._codes.pop(code_id, None) is not None

    def _prune(self, now: float) -> None:
        # Keep a used/expired code visible briefly so the admin sees it was redeemed, then drop it.
        cutoff = now - 120
        for cid in [c.id for c in self._codes.values()
                    if (c.used_at or c.expires_at) < cutoff]:
            del self._codes[cid]
