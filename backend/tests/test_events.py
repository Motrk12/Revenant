"""Agent event ingestion: batches become events, detections and alerts; identity is enforced."""

from sqlalchemy import select

from revenant_backend.models import Alert, Detection, Endpoint, Event, FileVersion


def test_events_require_client_certificate(client):
    response = client.post("/api/v1/events", json={"events": [], "features": []})
    assert response.status_code == 403


def test_event_batch_creates_events_and_registers_endpoint(client, session, agent_headers):
    batch = {
        "hostname": "PC-01",
        "os_version": "Windows 11",
        "agent_version": "0.1.0",
        "events": [
            {"type": "file", "payload": {"path": "C:/docs/a.txt", "op": "modify"}},
            {"type": "process", "payload": {"image": "notepad.exe"}},
        ],
        "features": [],
    }
    response = client.post("/api/v1/events", headers=agent_headers, json=batch)
    assert response.status_code == 200
    body = response.json()
    assert body["accepted_events"] == 2

    cn = agent_headers["X-Client-Cert-CN"]
    endpoint = session.scalar(select(Endpoint).where(Endpoint.client_cn == cn))
    assert endpoint is not None
    assert endpoint.hostname == "PC-01" and endpoint.agent_version == "0.1.0"
    assert len(session.scalars(select(Event)).all()) == 2


def test_ransomware_feature_batch_yields_detection_and_alert(client, session, agent_headers):
    # FakeHost classifies any sample as ransomware, score 0.97 (>= respond threshold).
    batch = {
        "hostname": "PC-01",
        "features": [{"kind": "behaviour", "values": [[0.0] * 4] * 30}],
        "events": [],
    }
    response = client.post("/api/v1/events", headers=agent_headers, json=batch)
    assert response.status_code == 200
    detections = response.json()["detections"]
    assert len(detections) == 1
    assert detections[0]["verdict"] == "ransomware"
    assert detections[0]["score"] == 0.97
    assert detections[0]["technique"] == "T1486"

    row = session.scalars(select(Detection)).one()
    assert row.model_kind == "behaviour" and row.verdict == "ransomware"
    alert = session.scalars(select(Alert).where(Alert.detection_id == row.id)).one()
    assert alert.severity == "critical"  # score >= respond_threshold


def test_file_version_event_records_metadata(client, session, agent_headers):
    batch = {
        "hostname": "PC-01",
        "events": [
            {
                "type": "file_version",
                "payload": {"path": "C:/docs/a.txt", "sha256": "a" * 64, "size_bytes": 128},
            }
        ],
        "features": [],
    }
    assert client.post("/api/v1/events", headers=agent_headers, json=batch).status_code == 200
    version = session.scalars(select(FileVersion)).one()
    assert version.path == "C:/docs/a.txt"
    assert version.sha256 == "a" * 64 and version.size_bytes == 128


class _ShapeCheckingHost:
    """Rejects any behaviour sample that is not 30 steps of 4 features, as the real host does."""

    available = ["behaviour"]

    def classify(self, kind, values):
        if len(values) != 30 or any(len(step) != 4 for step in values):
            raise ValueError(f"{kind} expects 4 features at rank 3, got {len(values)} values")
        return {"model_kind": kind, "verdict": "benign", "score": 0.0, "confidence": 1.0,
                "technique": None}


def test_a_sample_the_model_cannot_take_is_skipped_not_the_whole_batch(
    app, client, session, agent_headers
):
    # An agent sending the old single-window vector must not lose its events and file versions.
    app.state.inference_host = _ShapeCheckingHost()
    batch = {
        "hostname": "PC-01",
        "os_version": "Windows 11",
        "events": [
            {
                "type": "file_version",
                "payload": {"path": "C:/docs/a.txt", "sha256": "b" * 64, "size_bytes": 64},
            }
        ],
        "features": [{"kind": "behaviour", "values": [0.5] * 7}],
    }
    response = client.post("/api/v1/events", headers=agent_headers, json=batch)
    assert response.status_code == 200
    body = response.json()
    assert body["accepted_events"] == 1
    assert body["detections"] == []
    assert len(body["rejected_samples"]) == 1
    assert body["rejected_samples"][0].startswith("behaviour:")

    assert session.scalars(select(FileVersion)).one().sha256 == "b" * 64
    assert session.scalars(select(Endpoint)).one().hostname == "PC-01"
    assert session.scalars(select(Detection)).all() == []


def test_behaviour_detection_restores_everything_written_in_its_window(
    client, session, agent_headers
):
    # The behaviour sample judges 30 s of writes, so files versioned in an earlier batch of that
    # span are damaged too, not only the ones in the batch that tipped the score.
    def version(path):
        return {"type": "file_version", "payload": {"path": path, "sha256": "c" * 64}}

    first = {"hostname": "PC-01", "events": [version("C:/docs/a.txt")], "features": []}
    assert client.post("/api/v1/events", headers=agent_headers, json=first).status_code == 200
    second = {
        "hostname": "PC-01",
        "events": [version("C:/docs/b.txt")],
        "features": [{"kind": "behaviour", "values": [[5.0, 13.0, 0.95, 0.9]] * 30}],
    }
    assert client.post("/api/v1/events", headers=agent_headers, json=second).status_code == 200

    from revenant_backend.models import RecoveryJob

    assert session.scalars(select(RecoveryJob)).one().total_files == 2


RANSOM_WINDOW = [[5.0, 13.0, 0.95, 0.9]] * 30


def _commands(session, kind):
    from revenant_backend.models import Command

    return session.scalars(select(Command).where(Command.kind == kind)).all()


def test_the_process_that_wrote_the_most_is_stopped_not_the_newest_one(
    client, session, agent_headers
):
    # The encryptor started batches ago; the only process start in this batch is a Windows helper,
    # which the old rule would have killed.
    batch = {
        "hostname": "PC-01",
        "events": [{"type": "process", "payload": {"image": "backgroundTaskHost.exe", "pid": 11468}}],
        "features": [{
            "kind": "behaviour",
            "values": RANSOM_WINDOW,
            "suspect": {
                "pid": 4821,
                "image": "encryptor.exe",
                "path": "C:/Users/me/Downloads/encryptor.exe",
                "started_at": "2026-10-16T15:00:40+00:00",
                "write_bytes": 52_428_800,
            },
        }],
    }
    assert client.post("/api/v1/events", headers=agent_headers, json=batch).status_code == 200

    [terminate] = _commands(session, "terminate")
    assert terminate.target == "pid:4821"
    assert terminate.args["image"] == "encryptor.exe"
    assert terminate.args["started_at"].startswith("2026-10-16T15:00:40")
    # The PID-reuse guard travels inside the signature, so it cannot be stripped in transit.
    import base64
    import json

    assert json.loads(base64.b64decode(terminate.signed_payload))["args"] == terminate.args
    [quarantine] = _commands(session, "quarantine")
    assert quarantine.target == "C:/Users/me/Downloads/encryptor.exe"
    assert all("11468" not in c.target for c in _commands(session, "terminate"))


def test_without_a_suspect_the_newest_process_in_the_batch_is_still_used(
    client, session, agent_headers
):
    # An agent from before write attribution sends no suspect; behaviour is as before.
    batch = {
        "hostname": "PC-01",
        "events": [{"type": "process", "payload": {"image": "evil.exe", "pid": 77}}],
        "features": [{"kind": "behaviour", "values": RANSOM_WINDOW}],
    }
    assert client.post("/api/v1/events", headers=agent_headers, json=batch).status_code == 200
    [terminate] = _commands(session, "terminate")
    assert terminate.target == "pid:77" and terminate.args == {"image": "evil.exe"}


def test_a_critical_process_named_as_the_writer_is_never_killed(client, session, agent_headers):
    from revenant_backend.models import Action

    batch = {
        "hostname": "PC-01",
        "events": [],
        "features": [{
            "kind": "behaviour",
            "values": RANSOM_WINDOW,
            "suspect": {"pid": 1200, "image": "svchost.exe", "write_bytes": 1_000_000},
        }],
    }
    assert client.post("/api/v1/events", headers=agent_headers, json=batch).status_code == 200
    assert _commands(session, "terminate") == []
    kinds = [a.kind for a in session.scalars(select(Action)).all()]
    assert "skip_terminate_critical" in kinds


def test_high_entropy_versions_in_the_window_are_suspect(session, client, agent_headers):
    from revenant_backend.services.ingest import _recently_changed

    def version(path, sha, ratio):
        payload = {"path": path, "sha256": sha, "high_entropy_ratio": ratio}
        return {"type": "file_version", "payload": payload}

    batch = {
        "hostname": "PC-01",
        "events": [version("C:/a.txt", "1" * 64, 0.0), version("C:/a.txt", "2" * 64, 1.0)],
        "features": [],
    }
    assert client.post("/api/v1/events", headers=agent_headers, json=batch).status_code == 200
    endpoint = session.scalars(select(Endpoint)).one()
    paths, suspect = _recently_changed(session, endpoint.id, 35)
    assert paths == ["C:/a.txt"]
    assert suspect == frozenset({"2" * 64})


def test_a_write_the_agent_could_not_back_up_is_still_restored(session, client, agent_headers):
    # The simulator renames a file right after rewriting it, so the agent often sees only the
    # Modified event; the rename itself names the new path and is not a write.
    from revenant_backend.services.ingest import _recently_changed

    batch = {
        "hostname": "PC-01",
        "events": [
            {"type": "file", "payload": {"path": "C:/doc1.txt", "kind": "Modified"}},
            {"type": "file", "payload": {"path": "C:/doc1.txt.locked", "kind": "Renamed"}},
            {"type": "file", "payload": {"path": "C:/gone.txt", "kind": "Deleted"}},
        ],
        "features": [],
    }
    assert client.post("/api/v1/events", headers=agent_headers, json=batch).status_code == 200
    endpoint = session.scalars(select(Endpoint)).one()
    assert _recently_changed(session, endpoint.id, 35) == (["C:/doc1.txt"], frozenset())
