"""Vault settings: where versions are stored and the two role tokens that gate access."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="REVENANT_VAULT_", env_file=".env", extra="ignore")

    # Where version blobs and the index live. In the container this is the /data volume.
    data_dir: Path = Path("/data")

    # Two roles. The agent token is the key all PCs used to share; it may only push new versions —
    # never list, read or delete — and stops working once every PC has a key of its own (access.py).
    # The backend (server) token may list and read for restore, and delete, and the PCs' own keys
    # are computed from it. Empty in unit tests, which pass tokens explicitly; required in
    # deployment.
    agent_token: str = ""
    backend_token: str = ""

    # Free space the vault leaves on its disk. Below it, new versions are refused (507) and the
    # agents keep them on their list: a full disk would stop the database and Windows as well.
    min_free_mb: int = 1024

    # TLS for the vault's listener: the management server's certificate and key
    # (infra/certs/backend). Required whenever another machine can reach the vault, because what
    # the agent pushes is the protected files' contents; revenant_vault.serve refuses a
    # non-loopback address without them.
    tls_cert: Path | None = None
    tls_key: Path | None = None


@lru_cache
def get_settings() -> Settings:
    return Settings()
