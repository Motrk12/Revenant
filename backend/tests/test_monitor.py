"""Monitoring API: read-only console data — timeline, threat statistics, logs, recovery, vault
inventory and system status — and the two things it must never return (command argument values,
vault bytes)."""

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from revenant_backend import db
from revenant_backend.config import Settings
from revenant_backend.db import Base
from revenant_backend.main import create_app
from revenant_backend.models import (
    Action,
    Alert,
    Command,
    Detection,
    Endpoint,
    Event,
    FileVersion,
    Incident,
    RecoveryFile,
    RecoveryJob,
)

SECRET_BYTES = "VGhlIHVzZXIncyBkb2N1bWVudA=="  # base64 of a "document" a restore would carry


def _seed(session):
    now = datetime.now(UTC)
    pc = Endpoint(hostname="PC-01", client_cn="agent-pc01", status="recovered")
    lab = Endpoint(hostname="LAB-02", client_cn="agent-lab02")
    session.add_all([pc, lab])
    session.flush()

    session.add_all(
        [
            Event(
                endpoint_id=pc.id,
                type="file",
                ts=now - timedelta(minutes=3),
                payload={"path": "C:/docs/a.txt", "kind": "modified"},
            ),
            Event(
                endpoint_id=pc.id,
                type="process",
                ts=now - timedelta(minutes=2),
                payload={"image": "enc.exe", "pid": 4242},
            ),
        ]
    )
    threat = Detection(
        endpoint_id=pc.id,
        model_kind="behaviour",
        verdict="ransomware",
        score=0.999873,
        technique="T1486",
        ts=now - timedelta(minutes=2),
    )
    benign = Detection(
        endpoint_id=lab.id,
        model_kind="behaviour",
        verdict="benign",
        score=0.02,
        ts=now - timedelta(minutes=1),
    )
    scan = Detection(
        endpoint_id=lab.id,
        model_kind="network",
        verdict="portscan",
        score=0.91,
        technique="T1046",
        ts=now - timedelta(minutes=1),
    )
    session.add_all([threat, benign, scan])
    session.flush()
    session.add(Alert(detection_id=threat.id, severity="critical"))

    incident = Incident(
        endpoint_id=pc.id, severity="critical", state="resolved", title="Ransomware on PC-01"
    )
    session.add(incident)
    session.flush()
    action = Action(
        incident_id=incident.id,
        kind="restore",
        target="C:/docs/a.txt",
        result="ok",
        detection_id=threat.id,
    )
    session.add(action)
    session.flush()
    issued = now - timedelta(seconds=30)
    session.add(
        Command(
            endpoint_id=pc.id,
            action_id=action.id,
            kind="restore",
            target="C:/docs/a.txt",
            args={"content_base64": SECRET_BYTES},
            signed_payload="e30=",
            signature="c2lnbmF0dXJlLWJ5dGVzLWhlcmU=",
            status="acked",
            success=True,
            result="ab" * 32,
            issued_at=issued,
            delivered_at=issued + timedelta(seconds=0.1),
            acked_at=issued + timedelta(seconds=0.3),
        )
    )
    job = RecoveryJob(incident_id=incident.id, status="done", total_files=2, restored_files=1)
    session.add(job)
    session.flush()
    session.add_all(
        [
            RecoveryFile(
                job_id=job.id,
                path="C:/docs/a.txt",
                clean_version=1,
                clean_sha256="ab" * 32,
                restored_sha256="ab" * 32,
                status="restored",
            ),
            RecoveryFile(job_id=job.id, path="C:/docs/b.txt", status="no_clean_version"),
        ]
    )
    session.add_all(
        [
            FileVersion(
                endpoint_id=pc.id,
                path="C:/docs/a.txt",
                sha256="11" * 32,
                size_bytes=100,
                ts=now - timedelta(hours=2),
            ),
            FileVersion(
                endpoint_id=pc.id,
                path="C:/docs/a.txt",
                sha256="ab" * 32,
                size_bytes=120,
                ts=now - timedelta(hours=1),
            ),
            FileVersion(
                endpoint_id=pc.id,
                path="C:/docs/c.txt",
                sha256="cc" * 32,
                size_bytes=50,
                ts=now - timedelta(minutes=30),
            ),
        ]
    )
    session.commit()
    return pc, lab


def test_system_status_reports_uptime_resources_and_row_counts(client, session):
    _seed(session)
    status = client.get("/api/v1/system/status").json()
    assert status["uptime_seconds"] >= 0 and status["hostname"]
    assert status["row_counts"]["detections"] == 3
    assert status["row_counts"]["file_versions"] == 3
    # CPU / memory may be unavailable on an exotic platform, but are never invented
    assert status["cpu_percent"] is None or 0 <= status["cpu_percent"] <= 100
    if status["memory"] is not None:
        assert 0 < status["memory"]["used_bytes"] <= status["memory"]["total_bytes"]


def test_timeline_buckets_threats_apart_from_benign(client, session):
    _seed(session)
    tl = client.get("/api/v1/stats/timeline?minutes=60").json()
    assert tl["bucket_seconds"] == 60 and len(tl["points"]) == 60
    total = lambda key: sum(p[key] for p in tl["points"])  # noqa: E731
    assert total("events") == 2
    assert total("threats") == 2 and total("benign") == 1
    assert total("alerts") == 1 and total("actions") == 1 and total("commands") == 1


def test_timeline_widens_its_buckets_for_long_windows(client):
    tl = client.get("/api/v1/stats/timeline?minutes=1440").json()
    assert tl["bucket_seconds"] == 300 and len(tl["points"]) == 288


def test_threat_stats_rank_threats_and_endpoints(client, session):
    _seed(session)
    stats = client.get("/api/v1/stats/threats").json()
    assert stats["totals"] == {"detections": 3, "threats": 2, "benign": 1}
    verdicts = {t["verdict"] for t in stats["threats"]}
    assert verdicts == {"ransomware", "portscan"}  # benign is never listed as a threat
    ransomware = next(t for t in stats["threats"] if t["verdict"] == "ransomware")
    assert ransomware["technique"] == "T1486" and ransomware["max_score"] == 0.999873
    pc = next(e for e in stats["endpoints"] if e["hostname"] == "PC-01")
    assert pc["threats"] == 1 and pc["incidents"] == 1


def test_detection_log_includes_benign_and_filters(client, session):
    _seed(session)
    rows = client.get("/api/v1/detections").json()
    assert len(rows) == 3 and rows[0]["hostname"] in {"PC-01", "LAB-02"}
    assert [r["verdict"] for r in client.get("/api/v1/detections?verdict=benign").json()] == [
        "benign"
    ]
    assert len(client.get("/api/v1/detections?min_score=0.9").json()) == 2


def test_event_log_filters_by_type(client, session):
    _seed(session)
    assert len(client.get("/api/v1/events").json()) == 2
    procs = client.get("/api/v1/events?type=process").json()
    assert len(procs) == 1 and procs[0]["payload"]["image"] == "enc.exe"


def test_command_log_never_returns_argument_values(client, session):
    _seed(session)
    rows = client.get("/api/v1/command-log").json()
    assert len(rows) == 1
    row = rows[0]
    assert row["arg_names"] == ["content_base64"]
    assert SECRET_BYTES not in str(rows)  # the file's bytes are the user's data
    assert row["signature_prefix"] == "c2lnbmF0dXJlLWJ5"
    assert abs(row["ack_seconds"] - 0.3) < 1e-6


def test_recovery_jobs_report_per_file_verification(client, session):
    _seed(session)
    jobs = client.get("/api/v1/recovery-jobs").json()
    assert len(jobs) == 1 and jobs[0]["status"] == "done"
    assert jobs[0]["states"] == {"restored": 1, "no_clean_version": 1}
    assert jobs[0]["verified"] == 1 and jobs[0]["next_try_at"] is None
    rows = client.get(f"/api/v1/recovery-jobs/{jobs[0]['id']}/files").json()
    assert rows[0]["path"] == "C:/docs/b.txt"  # what needs attention comes first
    files = {f["path"]: f for f in rows}
    assert files["C:/docs/a.txt"]["verified"] is True
    assert files["C:/docs/b.txt"]["verified"] is False
    assert files["C:/docs/b.txt"]["status"] == "no_clean_version"


def test_the_files_of_an_unknown_recovery_are_not_found(client):
    assert client.get("/api/v1/recovery-jobs/99/files").status_code == 404


def test_vault_status_says_when_the_vault_is_missing_or_down(app, client):
    from revenant_backend.vault_client import VaultUnavailable

    class Vault:
        def stats(self):
            return {"versions": 3, "disk_free_bytes": 5}

    class Down:
        def stats(self):
            raise VaultUnavailable("no answer (ConnectError)")

    url = "/api/v1/vault/status"
    app.state.vault = None
    assert client.get(url).json()["available"] is False
    app.state.vault = Down()
    assert client.get(url).json()["reason"] == "no answer (ConnectError)"
    app.state.vault = Vault()
    assert client.get(url).json() == {
        "available": True, "reason": None, "versions": 3, "disk_free_bytes": 5
    }


def test_vault_inventory_is_metadata_per_file(client, session):
    _seed(session)
    inv = client.get("/api/v1/vault/inventory").json()
    assert inv["files"] == 2 and inv["versions"] == 3 and inv["total_bytes"] == 270
    a = next(i for i in inv["items"] if i["path"] == "C:/docs/a.txt")
    assert a["versions"] == 2 and a["latest_sha256"] == "ab" * 32  # newest version wins
    assert all("content" not in key for item in inv["items"] for key in item)
    assert a["first_ts"] and a["latest_ts"] >= a["first_ts"] and a["hostname"]


def test_the_vault_inventory_is_searched_on_the_server(client, session):
    """The page shows a part of what can be a hundred thousand files."""
    _seed(session)

    def search(q, **more):
        return client.get("/api/v1/vault/inventory", params={"q": q, **more}).json()

    found = search("A.TXT")
    assert [i["path"] for i in found["items"]] == ["C:/docs/a.txt"]
    assert found["matching"] == 1 and found["files"] == 2 and found["items"][0]["versions"] == 2
    assert search("100%")["matching"] == 0  # not a wildcard
    everything = search("", limit=1)
    assert everything["matching"] == 2 and len(everything["items"]) == 1
    host = everything["items"][0]["hostname"]
    assert search(host.lower())["matching"] == 2


def test_monitoring_routes_are_read_only(client):
    for path in (
        "/api/v1/stats/threats",
        "/api/v1/detections",
        "/api/v1/command-log",
        "/api/v1/vault/inventory",
        "/api/v1/system/status",
    ):
        assert client.post(path).status_code == 405
        assert client.delete(path).status_code == 405


def test_monitoring_routes_require_the_operator_token(tmp_path):
    settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'mon.db').as_posix()}",
        operator_token="s3cret",
    )
    db.configure(settings.database_url)
    Base.metadata.create_all(db.get_engine())
    client = TestClient(create_app(settings))
    for path in (
        "/api/v1/system/status",
        "/api/v1/stats/timeline",
        "/api/v1/stats/threats",
        "/api/v1/detections",
        "/api/v1/events",
        "/api/v1/command-log",
        "/api/v1/recovery-jobs",
        "/api/v1/vault/inventory",
        "/api/v1/vault/status",
    ):
        assert client.get(path).status_code == 401, path
        assert client.get(path, headers={"X-Operator-Token": "s3cret"}).status_code == 200, path
    Base.metadata.drop_all(db.get_engine())


def test_policy_table_is_computed_from_the_policy_module(client, session):
    from revenant_backend.services import policy

    _seed(session)
    table = client.get("/api/v1/policy/table").json()
    assert table["modes"] == ["autonomous", "semi_auto", "manual"]
    for rule in table["rules"]:
        for mode, decision in rule["decision"].items():
            expected = "approval" if policy.requires_approval(mode, rule["action"]) else "immediate"
            assert decision == expected
    delete = next(r for r in table["rules"] if r["action"] == "delete")
    assert delete["irreversible"] and delete["decision"]["semi_auto"] == "approval"
    restore = next(r for r in table["rules"] if r["action"] == "restore")
    assert restore["hits"] == 1  # one restore action in the seeded audit log
