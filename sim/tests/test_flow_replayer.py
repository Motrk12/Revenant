"""The network flow replayer: recorded fixtures only, never a live scan."""

import json

import pytest

from revenant_sim import flow_replayer


def test_shipped_fixtures_load_and_are_the_same_width():
    """Every fixture flow must carry the 83-feature CIC-IDS2017 vector the network model expects."""
    for name in ("benign_flows", "portscan_flows", "dos_flows"):
        flows = flow_replayer.load_fixture(flow_replayer.FIXTURES_DIR / f"{name}.json")
        assert flows, f"{name} is empty"
        widths = {len(flow["values"]) for flow in flows}
        assert widths == {83}, f"{name} has mixed feature widths: {widths}"


def test_a_fixture_must_be_a_list(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"values": [1, 2, 3]}), encoding="utf-8")
    with pytest.raises(ValueError):
        flow_replayer.load_fixture(bad)


def test_to_sample_carries_the_source_ip_and_hint():
    sample = flow_replayer.to_sample(
        {"values": [0.5], "source_ip": "10.0.0.66", "technique_hint": "T1046", "label": "portscan"}
    )
    assert sample == {
        "kind": "network",
        "values": [0.5],
        "source_ip": "10.0.0.66",
        "technique_hint": "T1046",
    }
    assert "label" not in sample  # the label is ground truth, not something the backend is told


def test_to_sample_tolerates_a_flow_with_no_ip_or_hint():
    sample = flow_replayer.to_sample({"values": [0.1, 0.2]})
    assert sample["source_ip"] is None
    assert sample["technique_hint"] is None


def test_replay_posts_one_batch_per_flow():
    posted = []
    flows = flow_replayer.FIXTURES_DIR / "portscan_flows.json"
    expected = len(flow_replayer.load_fixture(flows))

    results = flow_replayer.replay(flows, lambda batch: posted.append(batch) or "ok")

    assert len(posted) == expected
    assert results == ["ok"] * expected
    for batch in posted:
        assert batch["events"] == []  # a replay reports features, not events
        assert len(batch["features"]) == 1
        assert batch["features"][0]["kind"] == "network"


def test_replay_sends_the_recorded_source_ips_in_order():
    flows = flow_replayer.FIXTURES_DIR / "portscan_flows.json"
    recorded = [f.get("source_ip") for f in flow_replayer.load_fixture(flows)]
    seen = []
    flow_replayer.replay(flows, lambda b: seen.append(b["features"][0]["source_ip"]))
    assert seen == recorded


def test_the_dos_fixture_carries_the_dos_hint():
    flows = flow_replayer.load_fixture(flow_replayer.FIXTURES_DIR / "dos_flows.json")
    assert flows and all(f["technique_hint"] == "T1498" and f["label"] == "dos" for f in flows)


def test_the_cli_refuses_without_the_sandbox_flag(tmp_path, monkeypatch):
    monkeypatch.delenv("SANDBOX", raising=False)
    fixture = tmp_path / "f.json"
    fixture.write_text("[]", encoding="utf-8")
    from revenant_sim.sandbox import SandboxViolation

    with pytest.raises(SandboxViolation):
        flow_replayer.main([str(fixture), "--cert", "c", "--key", "k", "--ca", "a"])
