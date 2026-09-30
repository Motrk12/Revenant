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
