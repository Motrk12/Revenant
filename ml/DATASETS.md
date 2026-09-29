# Datasets

Three public datasets back the three models. **None of the data is committed** — `ml/data/` is
gitignored. Download it yourself with the steps below. Every training run uses a time-respecting
split: the test set is always recorded *after* the training set.

You can build and test the whole pipeline **without any download** using smoke mode
(synthetic data, clearly flagged so it is never mistaken for real results):

```bash
python -m revenant_ml.train --smoke        # writes ONNX models to ml/artifacts/
python -m revenant_ml.evaluate             # writes ml/reports/metrics.json (synthetic: true)
```

| Model (`kind`) | Dataset | `ml/data/` subfolder |
| --- | --- | --- |
| `static` | EMBER2024 (static PE features) | `ember2024/` |
| `network` | CIC-IDS2017, corrected | `cicids2017/` |
| `behaviour` | RanSAP (storage access patterns) | `ransap/` |

---

## static — EMBER2024

Features and metadata only; the dataset never contains binaries. Feature extraction and download use
the authors' `thrember` package (an optional extra, since it is only on GitHub):

```bash
pip install -e "ml[ember]"
python -m revenant_ml.datasets.ember download        # PE train + test JSONL into ml/data/ember2024
python -m revenant_ml.datasets.ember vectorize       # sample + vectorize -> revenant_{train,test}.npz
```

- The full PE split is ~44 GB of JSONL; `vectorize` streams it and keeps a reproducible random
  sample (default 10%), keeping every ransomware-tagged row in the training sample since that class is
  rare. Tune with `--train-sample-rate` / `--test-sample-rate`.
- Split: train = first 52 weeks, test = last 12 weeks (the dataset's own temporal split).
- Labels: `benign` (label 0), `ransomware` (malicious with a ransomware `behavior` tag), `malware`
  (any other malicious). See `label_record` in `datasets/ember.py`.
- Source: <https://github.com/FutureComputing4AI/EMBER2024> · license per that repository.

## network — CIC-IDS2017 (corrected)

Use the **corrected** version (Engelen et al. / DistriNet), not the original — the original has
labelling and flow-construction errors.

```bash
python -m revenant_ml.datasets.cicids download       # CICIDS2017_improved.zip (~344 MB)
python -m revenant_ml.datasets.cicids summary        # row counts per class
```

- One zip with five day CSVs (`monday.csv` … `friday.csv`); the loader reads them straight from the
  zip. Columns include `Label` and `Attempted Category`.
- Flow-identifier columns (IPs, ports, flow id, timestamp) are dropped so the model learns traffic
  behaviour, not the lab's addressing. `inf`/`NaN` (zero-duration flows) map to `-1.0`.
- Labels are grouped into `benign, portscan, brute_force, dos, botnet, web_attack, infiltration,
  heartbleed` (see `LABEL_GROUPS`). `"… - Attempted"` flows carried no payload and are dropped by
  default.
- Split: latest 15% of each class held out for test (attacks run on different days, so a single
  global cut-off would strand whole classes).
- Source: <https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html>.

## behaviour — RanSAP

```bash
# Download from Kaggle, unzip into ml/data/ransap/ so paths look like:
#   ml/data/ransap/dataset/original/win7-120gb-hdd/WannaCry/WannaCry-20200422_15-26-42/ata_write.csv
python -m revenant_ml.train --models behaviour       # windows are cached under ml/data/ransap/.window_cache
```

- Each run directory has `ata_write.csv` (sec, nsec, LBA, size, entropy) and `ata_read.csv`
  (no header rows). Only the **write side** is used, because those are the quantities the Windows
  agent can also observe for protected files.
- Per-second windows → features (`write_ops_log`, `write_bytes_log`, `mean_write_entropy`,
  `high_entropy_write_ratio`) → overlapping sequences (length 30, stride 15).
- Benign programs: AESCrypt, Excel, Firefox, SDelete, Zip. Everything else is a ransomware family.
- Split: the latest recording of each program is held out for test, then again for validation, so
  no sequence straddles the split.
- Source: <https://github.com/manabu-hirano/RanSAP> · CC BY-ND 4.0 (cite Hirano et al. 2022, 2019).
