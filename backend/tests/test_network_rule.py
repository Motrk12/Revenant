"""The network rule tells a DoS from a port scan before the network model sees the flows.

The case it was written for, 19 Dec 2026: a web DoS on the console (port 8000) that the model called
"portscan" at 0.99.
"""

import json
from pathlib import Path

import pytest
from sqlalchemy import select

from revenant_backend.inference_host import TECHNIQUE_BY_VERDICT
from revenant_backend.models import Command, Detection, Incident
from revenant_backend.schemas import FeatureSampleIn
from revenant_backend.services import network_rule
from revenant_backend.services.network_rule import BURST_FLOWS, SCAN_PORTS

CARD = Path(__file__).resolve().parents[2] / "ml" / "artifacts" / "network" / "model_card.json"


def values(port: int, protocol: int = 6, packets: int = 2) -> list[float]:
    """A network feature vector with what the rule reads filled in; the rest stays zero."""
    v = [0.0] * 83
    v[network_rule.DST_PORT], v[network_rule.PROTOCOL] = float(port), float(protocol)
    v[network_rule.FWD_PACKETS] = v[network_rule.BWD_PACKETS] = packets / 2
    return v


def flow(port: int, source: str | None = "192.168.1.50", **kw) -> FeatureSampleIn:
    return FeatureSampleIn(kind="network", values=values(port, **kw), source_ip=source)


def flood(n: int = 150, port: int = 8000, source: str | None = "192.168.1.50"):
    return [flow(port, source) for _ in range(n)]


def scan(n: int = 150, source: str | None = "192.168.1.50", packets: int = 2):
    return [flow(1 + i, source, packets=packets) for i in range(n)]


# ------------------------------------------------------------------------------------- the rule
def test_a_burst_of_connections_to_one_port_is_a_dos():
    decision = network_rule.classify(flood())
    [verdict] = decision.verdicts
    assert (verdict.verdict, verdict.port, verdict.source_ip, verdict.flows) == (
        "dos", 8000, "192.168.1.50", 150
    )
    assert decision.handled == frozenset(range(150))  # none of it goes to the model


def test_probes_to_many_ports_are_a_port_scan():
    [verdict] = network_rule.classify(scan()).verdicts
    assert verdict.verdict == "portscan" and verdict.port is None


def test_a_dos_from_this_pc_itself_names_no_source_to_block():
    [verdict] = network_rule.classify(flood(source=None)).verdicts
    assert verdict.verdict == "dos" and verdict.source_ip is None


def test_of_this_pcs_own_flows_only_probes_count():
    # A browser that reopens its tabs finishes this many connections at once.
    own = [flow(443, None, packets=40) for _ in range(150)]
    assert network_rule.classify(own).verdicts == []
    assert len(network_rule.classify([flow(443, packets=40) for _ in range(150)]).verdicts) == 1


def test_this_pc_scans_when_it_knocks_on_services_not_when_it_has_many_peers():
    [verdict] = network_rule.classify(scan(source=None)).verdicts
    assert verdict.verdict == "portscan" and verdict.source_ip is None
    # A torrent on 21 December 2026: 100 ports, of them 80, 443, 53 and 123 below 1024.
    peers = [flow(port, None) for port in range(6881, 6981)]
    peers += [flow(port, None) for port in (80, 443, 443, 443, 53, 53, 123)]
    assert network_rule.classify(peers).verdicts == []
    assert len(network_rule.classify([flow(p) for p in range(6881, 7001)]).verdicts) == 1


def test_looking_up_many_names_at_once_is_no_dos_but_a_flood_of_packets_is():
    # 22 December 2026: 62 lookups with an answer, 30 without, and what was left of 41 connections.
    lookups = [flow(53, None, protocol=17) for _ in range(62)]
    lookups += [flow(53, None, protocol=17, packets=0) for _ in range(30)]
    leftovers = [flow(443, None) for _ in range(41)]
    for sample in leftovers:
        sample.values[network_rule.ACK_FLAGS] = 2.0
    assert network_rule.classify(lookups + leftovers).verdicts == []
    assert network_rule.classify([flow(53, None, protocol=17)] * 150).verdicts == []
    unanswered = [flow(53, None, protocol=17, packets=0)] * 150
    assert [v.verdict for v in network_rule.classify(unanswered).verdicts] == ["dos"]
    # From somebody else, all of it counts.
    assert [v.verdict for v in network_rule.classify([flow(53, protocol=17)] * 150).verdicts] == [
        "dos"]


def test_a_dos_still_counts_with_some_other_traffic_in_the_burst():
    samples = flood(130) + [flow(443) for _ in range(20)]  # 87% to port 8000
    [verdict] = network_rule.classify(samples).verdicts
    assert verdict.verdict == "dos" and verdict.port == 8000


def test_below_the_burst_the_model_decides():
    decision = network_rule.classify(flood(BURST_FLOWS - 1) + scan(SCAN_PORTS, source="10.0.0.9"))
    assert decision.verdicts == [] and decision.handled == frozenset()


def test_real_conversations_with_many_peers_are_not_a_scan():
    # Peer-to-peer software: many ports, but every flow carries data, so none is a probe.
    decision = network_rule.classify(scan(packets=40))
    assert decision.verdicts == [] and decision.handled == frozenset()


def test_each_source_is_judged_on_its_own():
    samples = flood(source="192.168.1.50") + scan(source="192.168.1.77") + [flow(443, "1.1.1.1")]
    decision = network_rule.classify(samples)
    assert {(v.verdict, v.source_ip) for v in decision.verdicts} == {
        ("dos", "192.168.1.50"), ("portscan", "192.168.1.77")
    }
    assert len(samples) - 1 not in decision.handled  # the lone flow is left for the model


def test_samples_it_cannot_read_are_left_alone():
    odd = [FeatureSampleIn(kind="network", values=[float("nan")] * 83, source_ip="10.0.0.1")] * 150
    behaviour = [FeatureSampleIn(kind="behaviour", values=[[0.0] * 4] * 30)] * 150
    assert network_rule.classify(odd + behaviour).verdicts == []


def test_the_verdicts_carry_the_models_technique_ids():
    [dos] = network_rule.classify(flood()).verdicts
    [scanned] = network_rule.classify(scan()).verdicts
    assert network_rule.detection(dos)["technique"] == "T1498"  # Network Denial of Service
    assert network_rule.detection(scanned)["technique"] == "T1046"  # Network Service Discovery
    assert network_rule.detection(dos)["model_kind"] == "network_rule"


@pytest.mark.skipif(not CARD.exists(), reason="network model card not exported")
def test_it_reads_the_features_the_model_card_names():
    columns = json.loads(CARD.read_text())["feature_columns"]
    assert columns[network_rule.DST_PORT] == "Dst Port"
    assert columns[network_rule.PROTOCOL] == "Protocol"
    assert columns[network_rule.FWD_PACKETS] == "Total Fwd Packet"
    assert columns[network_rule.BWD_PACKETS] == "Total Bwd packets"
    assert columns[network_rule.SYN_FLAGS] == "SYN Flag Count"
    assert columns[network_rule.RST_FLAGS] == "RST Flag Count"
    assert columns[network_rule.ACK_FLAGS] == "ACK Flag Count"


# ------------------------------------------------------------------------------ through the server
class _MislabellingHost:
    """The network model as it behaved on 19 Dec: every flow a port scan. Counts its calls."""

    def __init__(self):
        self.calls = 0

    @property
    def available(self):
        return ["network"]

    def classify(self, kind, values):
        self.calls += 1
        return {
            "model_kind": "network", "verdict": "portscan", "score": 0.99, "confidence": 0.99,
            "technique": TECHNIQUE_BY_VERDICT["portscan"],
        }


def _post(client, agent_headers, samples):
    batch = {
        "hostname": "PC-01",
        "events": [],
        "features": [s.model_dump() for s in samples],
    }
    resp = client.post("/api/v1/events", headers=agent_headers, json=batch)
    assert resp.status_code == 200
    return resp.json()


def test_a_web_dos_is_recorded_as_a_dos_not_the_models_port_scan(
    app, client, session, agent_headers
):
    host = app.state.inference_host = _MislabellingHost()
    result = _post(client, agent_headers, flood() + [flow(443, "1.1.1.1")])

    assert [(d["verdict"], d["model_kind"]) for d in result["detections"]] == [
        ("dos", "network_rule"),  # the burst, decided by the rule
        ("portscan", "network"),  # the one ordinary flow, still judged by the model
    ]
    assert host.calls == 1  # the 150 flood flows never reached the model
    incident = session.scalars(select(Incident)).one()
    assert incident.title == "dos on PC-01"

    # Block the source, then isolate. The model's lone "port scan" of the ordinary flow has nothing
    # to back it (services/corroboration.py), so 1.1.1.1 is left alone.
    commands = list(session.scalars(select(Command).order_by(Command.id)))
    kinds = [c.kind for c in commands]
    assert kinds.index("block_ip") < kinds.index("isolate")
    assert [c.target for c in commands if c.kind == "block_ip"] == ["192.168.1.50"]


def test_a_port_scan_is_still_a_port_scan(app, client, session, agent_headers):
    app.state.inference_host = _MislabellingHost()
    result = _post(client, agent_headers, scan())
    assert [(d["verdict"], d["model_kind"]) for d in result["detections"]] == [
        ("portscan", "network_rule")
    ]
    assert session.scalars(select(Incident)).one().title == "portscan on PC-01"


def test_the_rule_works_with_no_network_model_loaded(app, client, session, agent_headers):
    class _NoModels:
        available: list[str] = []

        def classify(self, kind, values):
            return None

    app.state.inference_host = _NoModels()
    _post(client, agent_headers, flood())
    assert session.scalars(select(Detection)).one().verdict == "dos"
