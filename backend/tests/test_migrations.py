"""The migrations on a real database file, as the launcher and Docker Compose run them."""

import json
import os
import sqlite3
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, make_url, text

from revenant_backend.config import get_settings

BACKEND = Path(__file__).resolve().parents[1]


def alembic_config() -> Config:
    config = Config(str(BACKEND / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND / "src/revenant_backend/migrations"))
    config.attributes["configure_logger"] = False
    return config


@pytest.fixture
def database(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    monkeypatch.setenv("REVENANT_DATABASE_URL", f"sqlite:///{path.as_posix()}")
    get_settings.cache_clear()  # the settings are read once per process
    yield alembic_config(), path
    get_settings.cache_clear()


@pytest.fixture
def postgresql(monkeypatch):
    """A database made for one test, on the server that REVENANT_TEST_DATABASE_URL names."""
    url = os.environ.get("REVENANT_TEST_DATABASE_URL", "")
    if not url.startswith("postgresql"):
        pytest.skip("no PostgreSQL server to test on")
    server = create_engine(url, isolation_level="AUTOCOMMIT")
    with server.connect() as connection:
        connection.execute(text("drop database if exists revenant_migrations"))
        connection.execute(text("create database revenant_migrations"))
    own = make_url(url).set(database="revenant_migrations").render_as_string(hide_password=False)
    monkeypatch.setenv("REVENANT_DATABASE_URL", own)
    get_settings.cache_clear()
    yield alembic_config()
    get_settings.cache_clear()
    with server.connect() as connection:
        connection.execute(text("drop database revenant_migrations"))
    server.dispose()


def test_the_migrations_work_on_postgresql_in_both_directions(postgresql):
    command.upgrade(postgresql, "head")
    command.check(postgresql)
    command.downgrade(postgresql, "base")
    command.upgrade(postgresql, "head")


def test_the_migrations_produce_exactly_the_models(database):
    config, _ = database
    command.upgrade(config, "head")
    command.check(config)  # raises when a model has no migration


def test_backed_up_versions_keep_their_measured_randomness(database):
    """An existing installation knows which of its versions are ordinary from the start."""
    config, path = database
    command.upgrade(config, "a3f1c5d7e9b2")
    with sqlite3.connect(path) as db:
        db.execute(
            "insert into endpoints (id, hostname, os_version, agent_version, status, client_cn,"
            " created_at)"
            " values (1, 'PC-01', 'Windows 11', '1.0', 'online', 'agent-pc01',"
            " '2026-12-01 09:00:00')"
        )
        for i, ratio in enumerate((0.0, 1.0), start=1):
            payload = {"path": f"C:/{i}.txt", "sha256": f"h{i}", "high_entropy_ratio": ratio}
            db.execute("insert into events (endpoint_id, type, ts, payload) values "
                       "(1, 'file_version', '2026-12-01 10:00:00', ?)", (json.dumps(payload),))
            db.execute("insert into file_versions (endpoint_id, path, sha256, size_bytes, ts) "
                       "values (1, ?, ?, 10, '2026-12-01 10:00:00')", (f"C:/{i}.txt", f"h{i}"))
    command.upgrade(config, "head")
    with sqlite3.connect(path) as db:
        rows = db.execute("select path, high_entropy_ratio from file_versions order by id")
        assert rows.fetchall() == [("C:/1.txt", 0.0), ("C:/2.txt", 1.0)]
    command.downgrade(config, "a3f1c5d7e9b2")
