"""Replays recorded network-flow fixtures to the backend — no live scanning, ever.

Each fixture is a pre-recorded flow feature vector (benign or attack) with an optional source IP
and a
label. The replayer posts them as network feature samples so the detection and response path can be
exercised deterministically and offline.
"""

import json
import os
from collections.abc import Callable
from pathlib import Path

FIXTURES_DIR = Path(__file__).resolve().parents[2] / "fixtures"


def load_fixture(path: str | os.PathLike[str]) -> list[dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("flow fixture must be a JSON list of flow records")
    return data


def to_sample(flow: dict) -> dict:
    """Turn a fixture flow record into a backend network feature sample."""
    return {
        "kind": "network",
        "values": flow["values"],
        "source_ip": flow.get("source_ip"),
        "technique_hint": flow.get("technique_hint"),
    }


def replay(fixture_path: str | os.PathLike[str], post: Callable[[dict], object]) -> list[object]:
    """Post every flow in the fixture via `post` (a function that sends one event batch). Returns
    whatever `post` returns per flow, so callers can assert on the backend's responses."""
    results = []
    for flow in load_fixture(fixture_path):
        batch = {"events": [], "features": [to_sample(flow)]}
        results.append(post(batch))
    return results
