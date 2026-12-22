"""Who is using the dashboard: the network admin, or one endpoint's own account.

Two ways in, both ending in an HttpOnly session cookie:
- the **network admin** signs in with the operator token and sees everything;
- an **endpoint account** (username and password, created by the admin) sees one endpoint only.

Scripts may still send the operator token as ``X-Operator-Token`` instead of signing in. With no
operator token configured the dashboard is open, as it was before sign-in existed; the launcher
always configures one.
"""

import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Literal

from fastapi import HTTPException, Request, status
from starlette.requests import HTTPConnection

SESSION_COOKIE = "revenant_session"


@dataclass(frozen=True)
class Principal:
    role: Literal["admin", "endpoint"]
    username: str | None = None
    endpoint_id: int | None = None
    account_id: int | None = None


ADMIN = Principal(role="admin")


class SessionStore:
    """Signed-in sessions, in memory: a restart signs everyone out, which is the safe direction."""

    def __init__(self, ttl_seconds: float):
        self._ttl = ttl_seconds
        self._sessions: dict[str, tuple[Principal, float]] = {}
        self._lock = threading.Lock()

    def create(self, principal: Principal) -> str:
        session_id = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[session_id] = (principal, time.monotonic() + self._ttl)
        return session_id

    def get(self, session_id: str | None) -> Principal | None:
        if not session_id:
            return None
        with self._lock:
            entry = self._sessions.get(session_id)
            if entry is None:
                return None
            principal, expires = entry
            if time.monotonic() >= expires:
                del self._sessions[session_id]
                return None
            return principal

    def revoke(self, session_id: str | None) -> None:
        with self._lock:
            self._sessions.pop(session_id or "", None)

    def revoke_account(self, account_id: int) -> None:
        with self._lock:
            for sid in [s for s, (p, _) in self._sessions.items() if p.account_id == account_id]:
                del self._sessions[sid]


class LoginThrottle:
    """After `limit` failed sign-ins from one address, refuse that address for `lockout` seconds."""

    def __init__(self, limit: int = 5, lockout_seconds: float = 60.0):
        self._limit = limit
        self._lockout = lockout_seconds
        self._failures: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def retry_after(self, key: str) -> float:
        with self._lock:
            count, until = self._failures.get(key, (0, 0.0))
            remaining = until - time.monotonic()
            return remaining if count >= self._limit and remaining > 0 else 0.0

    def failed(self, key: str) -> None:
        with self._lock:
            count, until = self._failures.get(key, (0, 0.0))
            if count >= self._limit and time.monotonic() >= until:
                count = 0  # the lockout has passed: start counting again
            count += 1
            until = time.monotonic() + self._lockout if count >= self._limit else 0.0
            self._failures[key] = (count, until)

    def succeeded(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


def token_matches(given: str | None, expected: str) -> bool:
    return bool(expected) and bool(given) and hmac.compare_digest(given.encode(), expected.encode())


def auth_required(conn: HTTPConnection) -> bool:
    return bool(conn.app.state.settings.operator_token)


def resolve_principal(conn: HTTPConnection) -> Principal | None:
    """The caller's identity from its session cookie or operator-token header, if any."""
    settings = conn.app.state.settings
    if not settings.operator_token:
        return ADMIN  # open dashboard: no operator token configured
    if token_matches(conn.headers.get("x-operator-token"), settings.operator_token):
        return ADMIN
    return conn.app.state.sessions.get(conn.cookies.get(SESSION_COOKIE))


def from_host(conn: HTTPConnection) -> bool:
    """True when the request comes from the management server the backend runs on.

    Loopback, or the same address the connection arrived on: a browser on the server that opens
    the management server's own LAN address connects from that address to itself.
    """
    client = conn.client.host if conn.client else ""
    server = conn.scope.get("server") or ("", 0)
    return client in ("127.0.0.1", "::1", "localhost") or (bool(client) and client == server[0])


def require_operator(request: Request) -> Principal:
    """Dashboard routes: only the network admin."""
    principal = resolve_principal(request)
    if principal is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="sign in required")
    if principal.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="network admin only"
        )
    return principal


def require_endpoint_user(request: Request) -> Principal:
    """The endpoint's own page: only a signed-in endpoint account."""
    principal = resolve_principal(request)
    if principal is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="sign in required")
    if principal.role != "endpoint":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="endpoint accounts only"
        )
    return principal


def require_host_admin(request: Request) -> Principal:
    """Account management: the network admin, and only from the management server itself."""
    principal = require_operator(request)
    if not from_host(request):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="endpoint accounts can only be managed from the management server itself",
        )
    return principal
