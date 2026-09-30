"""InferenceHost loads the ml package's exported ONNX models via the model_card contract."""

import json
from pathlib import Path

import pytest

from revenant_backend.inference_host import TECHNIQUE_BY_VERDICT, InferenceHost

ARTIFACTS = Path(__file__).resolve().parents[2] / "ml" / "artifacts"


def test_missing_artifacts_dir_is_empty(tmp_path):
    host = InferenceHost(tmp_path)
    assert host.available == []
    assert host.classify("static", [0.0]) is None


@pytest.mark.skipif(
    not (ARTIFACTS / "network" / "model.onnx").exists(),
    reason="train the network model first (see ml/DATASETS.md)",
)
def test_real_network_model_classifies():
    host = InferenceHost(ARTIFACTS, kinds=("network",))
    assert "network" in host.available
    card = json.loads((ARTIFACTS / "network" / "model_card.json").read_text())
    n_features = card["input_shape"][-1]

    result = host.classify("network", [0.0] * n_features)
    assert result is not None
    assert result["verdict"] in card["classes"]
    assert 0.0 <= result["score"] <= 1.0
    # verdicts that map to an ATT&CK technique carry it through
    if result["verdict"] in TECHNIQUE_BY_VERDICT:
        assert result["technique"] == TECHNIQUE_BY_VERDICT[result["verdict"]]
