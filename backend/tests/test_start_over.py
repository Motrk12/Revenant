"""Starting over: a clean database, the same PC, and nothing of before coming back into it."""

import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from revenant_backend.models import (
    Alert,
    Base,
    Detection,
    Endpoint,
    EndpointAccount,
    Event,
    FileVersion,
    Incident,
    RuntimeSetting,
)
from revenant_backend.services import fresh_start, identity
from revenant_backend.start_over import NotPossible, start_over

RANSOMWARE = {"kind": "behaviour", "values": [[0.0] * 4] * 30}


@pytest.fixture
def data(tmp_path, empty_database):
    """The data folder of a server that has been in use."""
    folder = tmp_path / "Revenant"
    (folder / "vault" / "blobs").mkdir(parents=True)
    (folder / "vault" / "blobs" / "one").write_bytes(b"a backup")
    engine = create_engine(f"sqlite:///{(folder / 'revenant.db').as_posix()}")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add_all([
            Endpoint(id=11, hostname="OLD", client_cn="old"),
            Endpoint(id=12, hostname="GONE", client_cn="gone", disconnected_at=datetime.now(UTC)),
            Endpoint(id=13, hostname="PC-01", client_cn="mine", cert_serial="ab12",
                     vault_generation=2, status="infected"),
            RuntimeSetting(key="mode", value="manual"),
            RuntimeSetting(key="installation_id", value="before"),
        ])
        session.flush()
        session.add_all([
            Event(endpoint_id=13, type="file", payload={}),
            Incident(endpoint_id=13, title="ransomware on PC-01"),
            EndpointAccount(username="user", password_hash="x", endpoint_id=13),
            FileVersion(endpoint_id=13, path="C:\\a.txt", sha256="0" * 64, size_bytes=1),
        ])
        session.commit()
    engine.dispose()
    return folder


def rows(folder, model):
    engine = create_engine(f"sqlite:///{(folder / 'revenant.db').as_posix()}")
    with Session(engine) as session:
        found = list(session.scalars(select(model)))
        session.expunge_all()
    engine.dispose()
    return found


def test_only_the_named_pc_and_the_mode_stay(data, tmp_path):
    aside = tmp_path / "kept" / "before"
    assert start_over(data, aside, ["mine"]) == ["mine"]

    [pc] = rows(data, Endpoint)
    # Its certificate goes on speaking for it, under a number no PC had: see start_over.py.
    assert (pc.id, pc.client_cn, pc.hostname, pc.cert_serial) == (14, "mine", "PC-01", "ab12")
    assert (pc.status, pc.own_vault_key, pc.vault_generation) == ("healthy", True, 0)
    for model in (Event, Detection, Alert, Incident, EndpointAccount, FileVersion):
        assert rows(data, model) == []
    settings = {s.key: s.value for s in rows(data, RuntimeSetting)}
    assert settings.keys() == {"mode", fresh_start.KEY} and settings["mode"] == "manual"
    assert not (data / "vault").exists()  # the vault makes itself a new one

    # Nothing is lost: moving it back undoes the reset.
    assert len(rows(aside, Endpoint)) == 3 and len(rows(aside, Incident)) == 1
    assert (aside / "vault" / "blobs" / "one").read_bytes() == b"a backup"


def test_a_refusal_changes_nothing(data, tmp_path):
    before = sorted(p.name for p in data.rglob("*"))
    for name in ("nobody", "gone"):
        with pytest.raises(NotPossible, match=f"no connected PC named {name}"):
            start_over(data, tmp_path / "aside", [name])
    (tmp_path / "taken").mkdir()
    with pytest.raises(NotPossible, match="exists already"):
        start_over(data, tmp_path / "taken", ["mine"])
    assert sorted(p.name for p in data.rglob("*")) == before
    assert not (tmp_path / "aside").exists()


def test_it_waits_until_revenant_is_closed(data, tmp_path):
    (data / "vault" / "index.db").write_bytes(b"")
    with closing(sqlite3.connect(data / "vault" / "index.db")) as in_use:
        in_use.execute("create table t (x)")
        try:
            start_over(data, tmp_path / "aside", ["mine"])
        except NotPossible as why:  # Windows
            assert "close Revenant first" in str(why)
            assert len(rows(data, Endpoint)) == 3
            assert (data / "vault" / "blobs" / "one").exists()
        else:  # other systems move a file that is open; the data went along with it
            assert (tmp_path / "aside" / "vault" / "blobs" / "one").exists()


def test_reports_from_before_are_answered_and_not_recorded(client, session, agent_headers):
    def send(**more):
        path = "C:\\a.txt"
        batch = {
            "hostname": "PC-01", "features": [RANSOMWARE], "vault_key": "an old one",
            "events": [{"type": "file_version", "payload": {"path": path, "sha256": "1" * 64}}],
            "found": [{"path": "C:\\b.txt", "sha256": "2" * 64, "size_bytes": 3,
                       "high_entropy_ratio": 0.1}], **more,
        }
        answer = client.post("/api/v1/events", json=batch, headers=agent_headers)
        assert answer.status_code == 200
        return answer.json()

    def kept():
        session.expire_all()
        return [session.scalar(select(func.count()).select_from(m))
                for m in (Event, Detection, Alert, Incident, FileVersion)]

    fresh_start.note(session, datetime.now(UTC) - timedelta(seconds=60))
    session.commit()

    answer = send(age_seconds=3600)
    assert answer["accepted_events"] == 0 and answer["detections"] == []
    assert answer["endpoint_id"] == session.scalar(select(Endpoint.id))  # the agent learns its id
    assert kept() == [0, 0, 0, 0, 0]

    answer = send(age_seconds=5)  # captured since
    assert answer["accepted_events"] == 1 and len(answer["detections"]) == 1
    assert 0 not in kept()


def test_a_pc_that_stays_gets_the_key_of_its_new_number(session):
    pc = Endpoint(id=14, hostname="PC-01", client_cn="mine", own_vault_key=True)
    session.add(pc)
    session.flush()
    old = identity.fingerprint(identity.vault_key("secret", 13, 2))
    assert identity.missing_vault_key(pc, old, "secret") == identity.vault_key("secret", 14, 0)
