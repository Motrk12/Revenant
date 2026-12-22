"""The encryption rule: ordinary files turning random-looking, and what the server does about it."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from revenant_backend.models import (
    Action,
    Command,
    Detection,
    Event,
    FileVersion,
    Incident,
    RecoveryFile,
)
from revenant_backend.services import encryption_rule, recovery
from revenant_backend.services.control_unit import RESULT_ONLY_COPY


def version(path, ratio, *, previous=None, sha=None, kind=None):
    payload = {"path": path, "sha256": sha or f"{path}:{ratio}:{kind}"[-64:],
               "high_entropy_ratio": ratio}
    if kind is not None:
        payload["format"] = kind
    if previous:
        payload["previous_path"] = previous
    return {"type": "file_version", "payload": payload}


def change(path, kind, old=None):
    payload = {"path": path, "kind": kind} | ({"old_path": old} if old else {})
    return {"type": "file", "payload": payload}


@pytest.fixture
def send(client, agent_headers):
    def _send(events, **batch):
        response = client.post(
            "/api/v1/events", headers=agent_headers,
            json={"hostname": "PC-01", "events": events, "features": [], **batch},
        )
        assert response.status_code == 200
        return response.json()["detections"]

    return _send


DOCS = [f"C:/docs/{i}.txt" for i in range(5)]


def test_five_documents_turning_random_is_an_attack(send, session):
    send([version(p, 0.0) for p in DOCS])
    assert send([version(p, 1.0) for p in DOCS[:4]]) == []  # four are not enough

    [found] = send([version(DOCS[4], 1.0)])

    assert (found["model_kind"], found["verdict"]) == ("rule", "ransomware")
    assert found["technique"] == "T1486"
    assert len(session.scalars(select(Incident)).all()) == 1
    # Everything that turned is repaired, also what arrived before the fifth file.
    listed = session.scalars(select(RecoveryFile.path)).all()
    assert listed == [] or sorted(listed) == DOCS  # listed only when a vault is configured


def test_photos_downloads_and_archives_never_count(send):
    """They look as random as ciphertext, but replace nothing: no earlier ordinary version."""
    assert send([version(f"C:/docs/IMG_{i}.jpg", 1.0) for i in range(60)]) == []
    # Editing an already compressed format changes random-looking content into random-looking.
    assert send([version(f"C:/docs/IMG_{i}.jpg", 1.0, sha=f"edited{i}") for i in range(60)]) == []


OFFICE = [f"C:/docs/{i}.docx" for i in range(5)]


def test_office_documents_and_photos_count_once_their_format_is_gone(send):
    """They are compressed, so they looked random all along: what encryption destroys is the format."""
    send([version(p, 1.0, kind="zip") for p in OFFICE])
    # Saving them again, or protecting them with a password, keeps a known format.
    assert send([version(p, 1.0, kind="zip", sha=f"{p}edited") for p in OFFICE]) == []
    assert send([version(p, 1.0, kind="ole", sha=f"{p}password") for p in OFFICE]) == []

    locked = [version(f"{p}.locked", 1.0, previous=p, kind="") for p in OFFICE]
    [found] = send(locked)
    assert found["model_kind"] == "rule"


def test_an_encrypted_copy_of_a_photo_counts_once_the_photo_is_gone(send):
    photos = [f"C:/docs/IMG_{i}.jpg" for i in range(5)]
    send([version(p, 1.0, kind="jpeg") for p in photos])
    copies = [version(f"{p}.locked", 1.0, kind="") for p in photos]
    assert send(copies) == []
    assert len(send([change(p, "Deleted") for p in photos])) == 1


def test_an_unknown_format_before_the_change_is_no_evidence(send):
    """Random-looking before and after, and never recognised: nothing shows what it was."""
    send([version(p, 1.0, kind="") for p in OFFICE])
    assert send([version(p, 1.0, kind="", sha=f"{p}again") for p in OFFICE]) == []


def test_ordinary_saves_never_count(send):
    for text in ("draft", "final"):
        assert send([version(p, 0.1, sha=f"{p}{text}") for p in DOCS]) == []


def test_a_file_rewritten_and_renamed_before_the_agent_could_read_it(send, session):
    """The fast attack: the new content is only ever seen under the new name."""
    send([version(p, 0.0) for p in DOCS])
    [found] = send([version(f"{p}.locked", 1.0, previous=p) for p in DOCS])
    assert found["model_kind"] == "rule"
    assert session.scalars(
        select(FileVersion.replaces).where(FileVersion.replaces.is_not(None))
    ).all() == DOCS


def test_a_second_attack_on_the_same_files_repairs_only_the_originals(send, session):
    """The first attack's encrypted copies are in the vault too. They are no files of their own, so
    the second attack must not bring them back."""
    everything = timedelta(minutes=1)
    send([version(p, 0.0) for p in DOCS])
    send([version(f"{p}.locked", 1.0, previous=p) for p in DOCS])
    for stored in session.scalars(select(FileVersion)):
        stored.ts -= everything
    for event in session.scalars(select(Event)):
        event.ts -= everything
    session.commit()

    send([version(p, 0.0, sha=f"{p}again") for p in DOCS])
    send([change(p, "Modified") for p in DOCS]
         + [change(f"{p}.locked", "Created") for p in DOCS]
         + [version(f"{p}.locked", 1.0, previous=p, sha=f"{p}second") for p in DOCS])

    since = datetime.now(UTC) - timedelta(seconds=35)
    assert sorted(recovery.changed_since(session, 1, since)[0]) == DOCS
    assert sorted(encryption_rule.turned_since(session, 1, since)[0]) == DOCS


@pytest.mark.parametrize("deleted_first", [True, False])
def test_encrypted_copies_count_once_the_originals_are_gone(send, deleted_first):
    send([version(p, 0.0) for p in DOCS])
    copies = [version(f"{p}.locked", 1.0) for p in DOCS]
    gone = [change(p, "Deleted") for p in DOCS]
    first, second = (gone, copies) if deleted_first else (copies, gone)
    assert send(first) == []
    assert [d["model_kind"] for d in send(second)] == ["rule"]


def test_compressed_copies_beside_the_originals_do_not_count(send):
    send([version(p, 0.0) for p in DOCS])
    assert send([version(f"{p}.gz", 1.0) for p in DOCS]) == []


def test_the_same_file_counts_once(send):
    send([version(p, 0.0) for p in DOCS])
    again = [version(DOCS[0], 1.0, sha=f"round{i}") for i in range(8)]
    renamed = [version(f"{DOCS[0]}.locked", 1.0, previous=DOCS[0])]
    assert send(again) == [] and send(renamed) == []


def test_it_stops_the_process_the_agent_named_and_never_guesses_one(send, session):
    start = {"type": "process", "payload": {"image": "backgroundTaskHost.exe", "pid": 11468}}
    send([version(p, 0.0) for p in DOCS])
    send([start, *(version(p, 1.0) for p in DOCS)])
    assert session.scalars(select(Command).where(Command.kind == "terminate")).all() == []

    more = [f"C:/more/{i}.txt" for i in range(5)]
    send([version(p, 0.0) for p in more])
    send([version(p, 1.0) for p in more], suspect={"pid": 4821, "image": "encryptor.exe"})
    [terminate] = session.scalars(select(Command).where(Command.kind == "terminate"))
    assert terminate.target == "pid:4821"


def test_only_the_encrypted_copies_are_deleted_and_only_once_the_original_is_back(
    send, session, client
):
    client.post("/api/v1/mode", json={"mode": "autonomous"})
    send([version(p, 0.0) for p in DOCS])
    encrypted = [version(f"{p}.locked", 1.0, previous=p) for p in DOCS]
    send([*encrypted, version("C:/docs/new.txt", 0.0)])
    # No vault in this app, so nothing could be restored: the encrypted copies are all that is left.
    deletes = session.scalars(select(Action).where(Action.kind == "delete")).all()
    assert {a.target for a in deletes} == {f"{p}.locked" for p in DOCS}
    assert {a.result for a in deletes} == {RESULT_ONLY_COPY}


def test_a_replayed_batch_is_recorded_but_not_acted_on(send, session):
    send([version(p, 0.0) for p in DOCS])
    [found] = send([version(p, 1.0) for p in DOCS], age_seconds=600)
    assert found["model_kind"] == "rule"
    assert session.scalars(select(Detection)).one() and not session.scalars(select(Incident)).all()


def test_it_can_be_turned_off(send, app):
    app.state.settings.turned_files_to_respond = 0
    send([version(p, 0.0) for p in DOCS])
    assert send([version(p, 1.0) for p in DOCS]) == []


def test_versions_from_an_agent_that_does_not_measure_content_never_count(send):
    def plain(path, sha):
        return {"type": "file_version", "payload": {"path": path, "sha256": sha}}

    send([plain(p, f"old{p}") for p in DOCS])
    assert send([version(p, 1.0) for p in DOCS]) == []


def test_a_document_written_moments_before_the_attack_is_still_a_clean_version(send, session):
    """Its versions are all younger than the window, so content decides which of them is clean. A
    Word document looks random, but it is recognisable."""
    send([version(p, 1.0, kind="zip", sha=f"good{i}") for i, p in enumerate(OFFICE)])
    send([version(p, 1.0, kind="", sha=f"bad{i}") for i, p in enumerate(OFFICE)])
    endpoint_id = session.scalar(select(FileVersion.endpoint_id).limit(1))
    since = datetime.now(UTC) - timedelta(seconds=35)
    expected = frozenset(f"bad{i}" for i in range(5))
    assert encryption_rule.turned_since(session, endpoint_id, since)[2] == expected
    assert recovery.changed_since(session, endpoint_id, since)[1] == expected
