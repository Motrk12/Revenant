"""HTTP client for the vault, using the backend (restore) role token.

Only the backend holds this token; it can list a file's versions and read a version's bytes to drive
recovery. The agent never uses this client — it has the write-only token.

When the vault serves HTTPS (it must whenever another machine can reach it), its certificate is
verified against the project's own CA rather than the system's public ones.
"""

import base64
from pathlib import Path

import httpx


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

    def list_versions(self, endpoint_id: int, path: str) -> list[dict]:
        resp = self._client.get(
            f"{self._base}/v1/versions",
            params={"endpoint_id": endpoint_id, "path": path},
            headers=self._auth,
        )
        resp.raise_for_status()
        return resp.json()

    def read_content(self, version_id: int) -> tuple[bytes, str]:
        """Return (bytes, sha256) for a version. The vault re-verifies the hash before returning."""
        resp = self._client.get(
            f"{self._base}/v1/versions/{version_id}/content", headers=self._auth
        )
        resp.raise_for_status()
        return resp.content, resp.headers.get("X-Sha256", "")

    def read_content_base64(self, version_id: int) -> tuple[str, str]:
        data, sha = self.read_content(version_id)
        return base64.b64encode(data).decode(), sha
