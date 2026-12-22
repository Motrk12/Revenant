# ml

Model training and evaluation (Python 3.11). Runs on the **management server**; the backend only
consumes the exported ONNX files via `revenant_ml.inference`.

## Models

| `kind` | Dataset | Algorithm | Classes |
| --- | --- | --- | --- |
| `static` | EMBER2024 (static PE) | LightGBM | benign / malware / ransomware |
| `network` | CIC-IDS2017 corrected | LightGBM | benign + attack classes |
| `behaviour` | RanSAP (storage writes) | PyTorch GRU sequence | benign / ransomware in progress |

Every split is **time-respecting** (test data recorded after training data); class imbalance is
handled with balanced class weights. All models export to ONNX with input `input` and output
`probabilities`, plus a `model_card.json` that tells the backend the classes, tensor shape and
preprocessing. See [`DATASETS.md`](DATASETS.md) for download steps — datasets live in `ml/data/` and
are never committed.

## Commands

```bash
# No downloads — synthetic "smoke" data, flagged so it is never mistaken for real results:
make train SMOKE=1        # or:  python -m revenant_ml.train --smoke
make eval                 # or:  python -m revenant_ml.evaluate

# Real datasets (after downloading per DATASETS.md):
make train                # trains every kind whose data is present
make eval                 # -> ml/reports/metrics.json + per-model PNG plots
```

`eval` reports accuracy, precision, recall, F1 (macro + weighted), false-positive rate, ROC-AUC and
per-attack-class F1 into `ml/reports/metrics.json`.

## Inference wrapper

```python
from revenant_ml.inference import Classifier
clf = Classifier()                       # loads ml/artifacts/<kind>/model.onnx
clf.classify(features, kind="network")   # -> {"verdict", "score", "confidence", "probabilities"}
```

`score` is the threat score `1 - P(benign)`, which the control unit compares against its thresholds.
Loading needs only `onnxruntime` + `numpy`, not LightGBM/PyTorch. EMBER downloading and PE feature
extraction need the optional extra: `pip install -e "ml[ember]"`.

**Status: implemented (Prompt 2).** Baseline metrics on the real held-out splits are produced by
`make eval` once the datasets are downloaded; the committed pipeline is verified end-to-end on smoke
data by `pytest ml`.
