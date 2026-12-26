"""HTTP client for the vault, using the backend (restore) role token.

Only the backend holds this token; it can list a file's versions and read a version's bytes to drive
recovery. The agent never uses this client — it has the write-only token.

When the vault serves HTTPS (it must whenever another machine can reach it), its certificate is
verified against the project's own CA rather than the system's public ones.

Two things can go wrong, and recovery answers them differently: the vault does not answer
(``VaultUnavailable``: every file waits and is tried again), or it answers that one copy is no
longer what was stored (``VersionDamaged``: that file's next older version is used).
"""

import base64
from pathlib import Path

import httpx


class VaultUnavailable(RuntimeError):
    """The vault did not answer, or could not serve this server's request."""


class VersionDamaged(RuntimeError):
    """The vault no longer has the bytes this version was stored with."""


def tls_verify(base_url: str, ca_path: str | Path | None) -> str | bool:
    """What httpx should verify an HTTPS vault against: our CA file when there is one."""
    if base_url.startswith("https://") and ca_path is not None and Path(ca_path).exists():
        return str(ca_path)
    return True


class VaultClient:
    def __init__(
        self, base_url: str, token: str, client: httpx.Client | None = None,
        ca_path: str | Path | None = None,
    ):
        self._base = base_url.rstrip("/")
        self._token = token
        self._client = client or httpx.Client(timeout=30.0, verify=tls_verify(base_url, ca_path))

    @property
    def _auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token}"}

    def _get(self, path: str, **kwargs) -> httpx.Response:
        return self._ask("GET", path, **kwargs)

    def _ask(self, method: str, path: str, *, stream: bool = False, **kwargs) -> httpx.Response:
        request = self._client.build_request(
            method, f"{self._base}{path}", headers=self._auth, **kwargs
        )
        try:
            response = self._client.send(request, stream=stream)
        except httpx.HTTPError as exc:
            raise VaultUnavailable(f"no answer ({type(exc).__name__})") from exc
        if response.is_success:
            return response
        response.close()
        about_one_version = path.startswith("/v1/versions/")
        if about_one_version and response.status_code in (
            httpx.codes.NOT_FOUND, httpx.codes.CONFLICT
        ):
            raise VersionDamaged(f"the vault answered {response.status_code} for this version")
        raise VaultUnavailable(f"the vault answered {response.status_code}")

    def available(self) -> bool:
        """Whether the vault answers at all, before a list of files is tried against it."""
        try:
            return self._get("/health").json().get("status") == "ok"
        except (VaultUnavailable, ValueError):
            return False

    def vault_id(self) -> str | None:
        """The id this vault was given when it was created; a new or emptied one has another."""
        return self._get("/health").json().get("vault_id")

    def stats(self) -> dict:
        """How much is stored and how much room is left on the vault's disk."""
        return self._get("/v1/stats").json()

    def set_access(self, *, shared_key: bool, generations: dict[int, int]) -> None:
        """Which keys may add versions: see services/identity.py."""
        self._ask("PUT", "/v1/access", json={
            "shared_key": shared_key,
            "generations": {str(endpoint_id): g for endpoint_id, g in generations.items()},
        })

    def list_versions(self, endpoint_id: int, path: str) -> list[dict]:
        return self._get(
            "/v1/versions", params={"endpoint_id": endpoint_id, "path": path}
        ).json()

    def check(self, version_id: int) -> None:
        """Have the vault re-verify a stored version without sending it. Raises when it is bad."""
        self._get(f"/v1/versions/{version_id}/check")

    def read_content(self, version_id: int) -> tuple[bytes, str]:
        """Return (bytes, sha256) for a version. The vault re-verifies the hash before returning."""
        response = self._get(f"/v1/versions/{version_id}/content")
        return response.content, response.headers.get("X-Sha256", "")

    def read_content_base64(self, version_id: int) -> tuple[str, str]:
        data, sha = self.read_content(version_id)
        return base64.b64encode(data).decode(), sha

    def open_content(self, version_id: int) -> httpx.Response:
        """The same, not read yet, for passing a large file on in chunks. Close it afterwards."""
        return self._get(f"/v1/versions/{version_id}/content", stream=True)
