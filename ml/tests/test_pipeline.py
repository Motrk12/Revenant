"""End-to-end smoke pipeline: train -> ONNX export -> inference -> evaluate, on synthetic data.

Proves the plumbing and the Prompt 2 acceptance criteria without the multi-GB dataset downloads.
"""

import time

import numpy as np
import pytest

from revenant_ml import artifacts
from revenant_ml.config import BEHAVIOUR, MODEL_KINDS, NETWORK, STATIC
from revenant_ml.evaluate import evaluate
from revenant_ml.inference import Classifier, ModelNotAvailable
from revenant_ml.training import prepare, train_and_export


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    artifacts_dir = tmp_path_factory.mktemp("artifacts")
    for kind in MODEL_KINDS:
        train_and_export(prepare(kind, smoke=True), artifacts_dir)
    return artifacts_dir


def test_all_models_export_onnx(trained):
    for kind in MODEL_KINDS:
        model_path = trained / kind / artifacts.MODEL_FILE
        assert model_path.exists() and model_path.stat().st_size > 0
        card = artifacts.read_card(trained / kind)
        assert card["synthetic"] is True
        assert card["output_name"] == "probabilities"


def test_classify_returns_verdict_and_score(trained):
    classifier = Classifier(trained)
    card = artifacts.read_card(trained / STATIC)
    n_features = card["input_shape"][-1]
    result = classifier.classify(np.zeros(n_features, dtype=np.float32), STATIC)
    assert result["verdict"] in card["classes"]
    assert 0.0 <= result["score"] <= 1.0
    assert pytest.approx(sum(result["probabilities"].values()), abs=1e-5) == 1.0


def test_sequence_model_accepts_2d_and_3d(trained):
    classifier = Classifier(trained)
    card = artifacts.read_card(trained / BEHAVIOUR)
    seq_len, n_features = card["input_shape"][1], card["input_shape"][2]
    single = classifier.classify(np.zeros((seq_len, n_features), np.float32), BEHAVIOUR)
    assert single["verdict"] in card["classes"]
    batch = classifier.classify_batch(np.zeros((4, seq_len, n_features), np.float32), BEHAVIOUR)
    assert len(batch) == 4


def test_inference_latency_under_50ms(trained):
    classifier = Classifier(trained)
    n_features = artifacts.read_card(trained / NETWORK)["input_shape"][-1]
    sample = np.zeros(n_features, dtype=np.float32)
    classifier.classify(sample, NETWORK)  # warm up ORT
    start = time.perf_counter()
    for _ in range(50):
        classifier.classify(sample, NETWORK)
    per_call_ms = (time.perf_counter() - start) / 50 * 1000
    assert per_call_ms < 50.0, f"inference too slow: {per_call_ms:.2f} ms"


def test_missing_model_raises(tmp_path):
    classifier = Classifier(tmp_path)
    assert classifier.available == []
    with pytest.raises(ModelNotAvailable):
        classifier.classify(np.zeros(4, dtype=np.float32), STATIC)


def test_evaluate_writes_all_metrics(trained, tmp_path):
    reports = tmp_path / "reports"
    report = evaluate(list(MODEL_KINDS), trained, reports, make_plots=False)
    assert (reports / "metrics.json").exists()
    assert report["synthetic"] is True
    for kind in MODEL_KINDS:
        metrics = report["models"][kind]["metrics"]
        for field in ("accuracy", "precision_macro", "recall_macro", "f1_macro",
                      "false_positive_rate", "roc_auc"):
            assert field in metrics
