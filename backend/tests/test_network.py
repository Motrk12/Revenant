"""Network path: a port scan triggers a block-source command; benign flows stay quiet."""

from sqlalchemy import select

from revenant_backend.inference_host import TECHNIQUE_BY_VERDICT
from revenant_backend.models import Alert, Command, Detection, Incident, RecoveryJob


class _NetworkHost:
    """Classifies network samples as a given verdict, mapping the technique like the real host."""

    def __init__(self, verdict: str, score: float):
        self._verdict = verdict
        self._score = score

    @property
    def available(self):
        return ["network"]

    def classify(self, kind, values):
        return {
            "model_kind": "network",
            "verdict": self._verdict,
            "score": self._score,
            "confidence": self._score,
            "technique": TECHNIQUE_BY_VERDICT.get(self._verdict),
        }


def _flow(port: float, source: str) -> dict:
    return {"kind": "network", "values": [port] + [0.0] * 82, "source_ip": source}


def test_port_scan_raises_t1046_and_blocks_source(app, client, session, agent_headers):
    app.state.inference_host = _NetworkHost("portscan", 0.95)
    batch = {
        "hostname": "PC-01",
        "events": [],
        "features": [_flow(port, "10.0.0.9") for port in (22, 80, 135, 445, 3389)],
    }
    resp = client.post("/api/v1/events", headers=agent_headers, json=batch)
    assert resp.status_code == 200
    detection = resp.json()["detections"][0]
    assert detection["verdict"] == "portscan"
    assert detection["technique"] == "T1046"  # Network Service Discovery

    # Autonomous response for a network intrusion: block the source IP, then isolate.
    kinds = [c.kind for c in session.scalars(select(Command).order_by(Command.id))]
    assert "block_ip" in kinds and "isolate" in kinds
    block = session.scalars(select(Command).where(Command.kind == "block_ip")).one()
    assert block.target == "10.0.0.9"
    assert kinds.index("block_ip") < kinds.index("isolate")  # block before isolate
    assert session.scalars(select(Incident)).one().state == "responding"
    # No file was touched, so the console must not list a recovery for it.
    assert session.scalars(select(RecoveryJob)).all() == []
    assert client.get("/api/v1/recovery-jobs").json() == []


def test_benign_flow_is_quiet(app, client, session, agent_headers):
    app.state.inference_host = _NetworkHost("benign", 0.05)
    batch = {
        "hostname": "PC-01",
        "events": [],
        "features": [_flow(443, "10.0.0.50")],
    }
    resp = client.post("/api/v1/events", headers=agent_headers, json=batch)
    assert resp.status_code == 200
    assert resp.json()["detections"][0]["verdict"] == "benign"
    # A benign detection row exists, but no alert, incident or command.
    assert session.scalars(select(Detection)).one().verdict == "benign"
    assert session.scalars(select(Alert)).all() == []
    assert session.scalars(select(Command)).all() == []
    assert session.scalars(select(Incident)).all() == []
