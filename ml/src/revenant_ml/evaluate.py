"""``python -m revenant_ml.evaluate`` — score the exported models on their held-out test sets.

Writes ml/reports/metrics.json (every metric the report needs) and, unless --no-plots, per-model
confusion-matrix and threat-score plots into ml/reports/.
"""

import argparse
import json
import sys
from pathlib import Path

import numpy as np

from revenant_ml import artifacts
from revenant_ml.config import ARTIFACTS_DIR, MODEL_KINDS, REPORTS_DIR
from revenant_ml.inference import Classifier
from revenant_ml.metrics import classification_metrics, threat_scores


def _plot(kind: str, card: dict, y_true, proba, benign_index, reports_dir: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    classes = card["classes"]
    y_pred = proba.argmax(axis=1)
    matrix = np.zeros((len(classes), len(classes)), dtype=int)
    for t, p in zip(y_true, y_pred, strict=True):
        matrix[t, p] += 1

    fig, (ax_cm, ax_sc) = plt.subplots(1, 2, figsize=(12, 5))
    im = ax_cm.imshow(matrix, cmap="Blues")
    ax_cm.set_title(f"{kind} confusion matrix")
    ax_cm.set_xticks(range(len(classes)), classes, rotation=45, ha="right")
    ax_cm.set_yticks(range(len(classes)), classes)
    ax_cm.set_xlabel("predicted")
    ax_cm.set_ylabel("true")
    for (r, c), v in np.ndenumerate(matrix):
        ax_cm.text(c, r, str(v), ha="center", va="center",
                   color="white" if v > matrix.max() / 2 else "black")
    fig.colorbar(im, ax=ax_cm, fraction=0.046)

    scores = threat_scores(proba, benign_index)
    is_benign = y_true == benign_index
    ax_sc.hist(scores[is_benign], bins=25, alpha=0.6, label="benign", color="#2e7d32")
    ax_sc.hist(scores[~is_benign], bins=25, alpha=0.6, label="threat", color="#c62828")
    ax_sc.set_title(f"{kind} threat score")
    ax_sc.set_xlabel("1 - P(benign)")
    ax_sc.set_ylabel("count")
    ax_sc.legend()
    fig.tight_layout()
    fig.savefig(reports_dir / f"{kind}.png", dpi=120)
    plt.close(fig)


def evaluate(
    kinds, artifacts_dir: Path, reports_dir: Path, make_plots: bool = True
) -> dict:
    classifier = Classifier(artifacts_dir, kinds=kinds)
    reports_dir.mkdir(parents=True, exist_ok=True)
    report: dict = {"models": {}}
    any_synthetic = False

    for kind in kinds:
        directory = Path(artifacts_dir) / kind
        if kind not in classifier.available:
            report["models"][kind] = {"status": "missing"}
            continue
        card = artifacts.read_card(directory)
        X_test, y_test = artifacts.read_test_set(directory)
        proba = classifier.predict_proba(X_test, kind)
        benign_index = card["classes"].index(card.get("benign_class", "benign"))
        metrics = classification_metrics(y_test, proba, card["classes"], benign_index)
        any_synthetic = any_synthetic or card.get("synthetic", False)
        report["models"][kind] = {
            "status": "ok",
            "synthetic": card.get("synthetic", False),
            "dataset": card.get("dataset"),
            "version": card.get("version"),
            "metrics": metrics,
        }
        print(f"{kind}: acc={metrics['accuracy']:.4f} f1_macro={metrics['f1_macro']:.4f} "
              f"fpr={metrics['false_positive_rate']} roc_auc={metrics['roc_auc']}")
        if make_plots:
            _plot(kind, card, y_test, proba, benign_index, reports_dir)

    report["synthetic"] = any_synthetic
    if any_synthetic:
        report["warning"] = "One or more models used SYNTHETIC smoke data; metrics are not real."
    (reports_dir / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nwrote {reports_dir / 'metrics.json'}")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate Revenant models on held-out test sets")
    parser.add_argument("--models", nargs="+", choices=MODEL_KINDS, default=list(MODEL_KINDS))
    parser.add_argument("--artifacts-dir", type=Path, default=ARTIFACTS_DIR)
    parser.add_argument("--reports-dir", type=Path, default=REPORTS_DIR)
    parser.add_argument("--no-plots", action="store_true")
    args = parser.parse_args(argv)

    report = evaluate(args.models, args.artifacts_dir, args.reports_dir, not args.no_plots)
    trained = [k for k, v in report["models"].items() if v.get("status") == "ok"]
    return 0 if trained else 1


if __name__ == "__main__":
    sys.exit(main())
