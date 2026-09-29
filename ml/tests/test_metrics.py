import numpy as np

from revenant_ml.metrics import classification_metrics, threat_scores


def test_threat_score_is_one_minus_benign():
    proba = np.array([[0.7, 0.2, 0.1], [0.1, 0.6, 0.3]])
    assert np.allclose(threat_scores(proba, benign_index=0), [0.3, 0.9])


def test_classification_metrics_has_every_reported_field():
    classes = ["benign", "malware", "ransomware"]
    y_true = np.array([0, 0, 1, 1, 2, 2])
    # Perfect predictions, as valid probability rows (each sums to 1.0).
    proba = np.full((6, 3), 0.1)
    proba[np.arange(6), y_true] = 0.8
    metrics = classification_metrics(y_true, proba, classes, benign_index=0)

    for field in (
        "accuracy",
        "precision_macro",
        "recall_macro",
        "f1_macro",
        "false_positive_rate",
        "roc_auc",
    ):
        assert field in metrics, field
    assert metrics["accuracy"] == 1.0
    assert metrics["false_positive_rate"] == 0.0
    assert set(metrics["per_class"]) == set(classes)
    for cls in classes:
        assert {"precision", "recall", "f1", "support"} <= set(metrics["per_class"][cls])


def test_false_positive_rate_counts_benign_flagged_as_threat():
    classes = ["benign", "attack"]
    y_true = np.array([0, 0, 0, 0, 1])
    # Two of four benign rows are (wrongly) predicted as attack.
    proba = np.array([[0.9, 0.1], [0.4, 0.6], [0.3, 0.7], [0.8, 0.2], [0.1, 0.9]])
    metrics = classification_metrics(y_true, proba, classes, benign_index=0)
    assert metrics["false_positive_rate"] == 0.5
