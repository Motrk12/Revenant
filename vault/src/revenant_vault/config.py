"""Vault settings: where versions are stored and the two role tokens that gate access."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="REVENANT_VAULT_", env_file=".env", extra="ignore")

    # Where version blobs and the index live. In the container this is the /data volume.
    data_dir: Path = Path("/data")

    # Two roles. The agent (PC) token may only push new versions — never list, read or delete.
    # The backend (laptop) token may list and read for restore, and delete. Empty in unit tests,
    # which pass tokens explicitly; required in deployment.
    agent_token: str = ""
    backend_token: str = ""


@lru_cache
def get_settings() -> Settings:
    return Settings()
