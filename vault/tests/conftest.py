"""Vault test fixtures: a store and an app on a temporary data directory with known tokens."""

import pytest
from fastapi.testclient import TestClient

from revenant_vault.config import Settings
from revenant_vault.main import create_app
from revenant_vault.store import VersionStore

AGENT_TOKEN = "agent-token"
BACKEND_TOKEN = "backend-token"


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        data_dir=tmp_path / "vault", agent_token=AGENT_TOKEN, backend_token=BACKEND_TOKEN
    )


@pytest.fixture
def store(settings) -> VersionStore:
    return VersionStore(settings.data_dir)


@pytest.fixture
def client(settings) -> TestClient:
    return TestClient(create_app(settings))


@pytest.fixture
def agent_auth() -> dict[str, str]:
    return {"Authorization": f"Bearer {AGENT_TOKEN}"}


@pytest.fixture
def backend_auth() -> dict[str, str]:
    return {"Authorization": f"Bearer {BACKEND_TOKEN}"}
