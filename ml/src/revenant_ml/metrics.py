"""Evaluation metrics shared by every model.

All models are scored the same way: multiclass metrics on the argmax prediction, plus a binary
"threat" view where every non-benign class counts as a detection and the threat score is
1 - P(benign). The false-positive rate and ROC-AUC use that binary view, because that is what the
control unit acts on.
"""

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
)


def threat_scores(probabilities: np.ndarray, benign_index: int) -> np.ndarray:
    return 1.0 - probabilities[:, benign_index]


def classification_metrics(
    y_true: np.ndarray, probabilities: np.ndarray, classes: list[str], benign_index: int = 0
) -> dict:
    y_true = np.asarray(y_true)
    y_pred = probabilities.argmax(axis=1)
    labels = list(range(len(classes)))

    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, zero_division=0
    )
    macro = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, average="macro", zero_division=0
    )
    weighted = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, average="weighted", zero_division=0
    )

    is_benign = y_true == benign_index
    predicted_threat = y_pred != benign_index
    false_positives = int(np.sum(is_benign & predicted_threat))
    fpr = false_positives / int(is_benign.sum()) if is_benign.any() else None

    threat_true = ~is_benign
    scores = threat_scores(probabilities, benign_index)
    roc_auc = (
        float(roc_auc_score(threat_true, scores))
        if threat_true.any() and is_benign.any()
        else None
    )
    present = np.unique(y_true)
    roc_auc_ovr = None
    if len(classes) > 2 and len(present) == len(classes):
        roc_auc_ovr = float(
            roc_auc_score(y_true, probabilities, multi_class="ovr", average="macro", labels=labels)
        )

    return {
        "samples": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision_macro": float(macro[0]),
        "recall_macro": float(macro[1]),
        "f1_macro": float(macro[2]),
        "precision_weighted": float(weighted[0]),
        "recall_weighted": float(weighted[1]),
        "f1_weighted": float(weighted[2]),
        "false_positive_rate": fpr,
        "roc_auc": roc_auc,
        "roc_auc_ovr_macro": roc_auc_ovr,
        "per_class": {
            name: {
                "precision": float(precision[i]),
                "recall": float(recall[i]),
                "f1": float(f1[i]),
                "support": int(support[i]),
            }
            for i, name in enumerate(classes)
        },
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=labels).tolist(),
    }
