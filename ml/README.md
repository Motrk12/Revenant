# ml

Model training and evaluation (Python 3.11). Runs on the **management laptop**; the backend only
consumes the exported ONNX files.

Planned (Prompt 2):

- **Datasets** (download steps in `DATASETS.md`; data lives in `ml/data/`, never committed):
  EMBER2024 (static PE), RanSAP / RanSMAP (behavioural storage/memory access), CIC-IDS2017 corrected
  (network flows).
- **Features + time-based train/test splits**, class weights for imbalance.
- **Models** — LightGBM static/behavioural classifier (benign / malware / ransomware), a
  gradient-boosted network-flow classifier, and a small PyTorch sequence model over the event stream.
  All exported to ONNX.
- **Evaluation** — accuracy, precision, recall, F1, false-positive rate, ROC-AUC and per-attack-class
  F1, written to `ml/reports/metrics.json` with plots.
- **Inference wrapper** — `classify(features) -> {verdict, score}` over the ONNX models.

**Status: skeleton.** Package and pinned dependencies only.
