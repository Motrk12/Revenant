"""Shared test fixtures: an app on a temporary SQLite DB, with a deterministic inference host.

Set REVENANT_TEST_DATABASE_URL to run the same tests on PostgreSQL, as the checks on GitHub do. It
has to be a database for this alone: every table in it is dropped.
"""

import os
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import make_url, text

from revenant_backend import db, models  # noqa: F401  (import registers tables)
from revenant_backend.config import Settings
from revenant_backend.db import Base
from revenant_backend.main import create_app
from revenant_backend.security.signing import CommandSigner

AGENT_CN = "agent-pc01"
OTHER_DATABASE = os.environ.get("REVENANT_TEST_DATABASE_URL", "")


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
        database_url=OTHER_DATABASE or f"sqlite:///{(tmp_path / 'revenant_test.db').as_posix()}",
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
    engine = db.configure(OTHER_DATABASE or f"sqlite:///{path.as_posix()}")
    if OTHER_DATABASE:
        Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    engine.dispose()
    return path


@pytest.fixture
def app(settings, signer, empty_database):
    if not OTHER_DATABASE:
        shutil.copyfile(empty_database, make_url(settings.database_url).database)
    engine = db.configure(settings.database_url)
    if OTHER_DATABASE:
        tables = ", ".join(table.name for table in Base.metadata.sorted_tables)
        with engine.begin() as connection:
            connection.execute(text("set lock_timeout = '10s'"))  # rather an error than a wait
            connection.execute(text(f"truncate {tables} restart identity cascade"))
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
