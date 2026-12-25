"""Shared test fixtures: an app on a temporary SQLite DB, with a deterministic inference host."""

import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import make_url

from revenant_backend import db, models  # noqa: F401  (import registers tables)
from revenant_backend.config import Settings
from revenant_backend.db import Base
from revenant_backend.main import create_app
from revenant_backend.security.signing import CommandSigner

AGENT_CN = "agent-pc01"


class FakeHost:
    """Deterministic stand-in for the ONNX inference host, so ingestion tests are repeatable."""

    def __init__(self, verdict: str = "ransomware", score: float = 0.97):
        self._verdict = verdict
        self._score = score

    @property
    def available(self) -> list[str]:
        return ["static", "network", "behaviour"]

    def classify(self, kind: str, values) -> dict:
        technique = "T1486" if self._verdict == "ransomware" else None
        return {
            "model_kind": kind,
            "verdict": self._verdict,
            "score": self._score,
            "confidence": self._score,
            "technique": technique,
        }


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        database_url=f"sqlite:///{(tmp_path / 'revenant_test.db').as_posix()}",
        dev_trust_cn_header=True,
        operator_token="",
        # The app fixture installs FakeHost, so loading the real models would be 0.6 s for nothing.
        artifacts_dir=tmp_path / "no-models",
    )


@pytest.fixture
def signer() -> CommandSigner:
    return CommandSigner.generate()


@pytest.fixture(scope="session")
def empty_database(tmp_path_factory) -> Path:
    """Every table, still empty. Made once and copied: creating them took most of a test's time."""
    path = tmp_path_factory.mktemp("schema") / "empty.db"
    engine = db.configure(f"sqlite:///{path.as_posix()}")
    Base.metadata.create_all(engine)
    engine.dispose()
    return path


@pytest.fixture
def app(settings, signer, empty_database):
    shutil.copyfile(empty_database, make_url(settings.database_url).database)
    engine = db.configure(settings.database_url)
    application = create_app(settings)
    application.state.inference_host = FakeHost()
    application.state.signer = signer  # deterministic signer for command tests
    yield application
    engine.dispose()


@pytest.fixture
def client(app) -> TestClient:
    return TestClient(app)


@pytest.fixture
def session(app):
    """A session on the same engine as the app, for seeding and asserting directly."""
    s = db.session_scope()
    try:
        yield s
    finally:
        s.close()


@pytest.fixture
def agent_headers() -> dict[str, str]:
    return {"X-Client-Cert-CN": AGENT_CN}
