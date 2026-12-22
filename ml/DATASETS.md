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
# One archive at a time (21.5 GB of zips in total; nothing is ever unpacked):
for a in Dot_Net_test Dot_Net_train Win64_test Win64_train Win32_test Win32_train; do
  python -m revenant_ml.datasets.ember fetch $a.zip  # download + sample -> ml/data/ember2024/chunks/
done
python -m revenant_ml.datasets.ember status          # which archives are done / safe to delete
python -m revenant_ml.datasets.ember combine         # chunks -> revenant_{train,test}.npz
```

- The full PE data is ~46 GB of JSONL inside 21.5 GB of zips. `fetch` reads the JSONL straight out of
  each zip and keeps a reproducible random sample — 10% of training rows plus **every**
  ransomware-tagged row (a rare class), and 25% of test rows with the natural class balance — so the
  result fits in an ordinary PC's RAM while covering every week. Change it with `--sample-rate`.
- `fetch` never deletes anything. Once `status` shows an archive as `safe_to_delete_zip`, its zip
  can be removed by hand to free space; the saved chunk is all training needs.
- Alternative if you have ~60 GB free: `download` unpacks everything via thrember, then `vectorize`.
- Split: train = first 52 weeks, test = last 12 weeks (the dataset's own temporal split).
- Labels: `benign` (label 0), `ransomware` (malicious with a ransomware `behavior` tag), `malware`
  (any other malicious). See `label_record` in `datasets/ember.py`.
- Source: <https://github.com/FutureComputing4AI/EMBER2024> · license per that repository.

## network — CIC-IDS2017 (corrected)

Use the **corrected** version (Liu, Engelen et al., IEEE CNS 2022 / DistriNet), not the original — the original has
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

The write side alone is ~31 GB over 1495 runs, which does not fit next to the EMBER feature files.
So the fetcher takes one run at a time and reclaims the disk as it goes — download the write trace,
cache its window features, truncate the raw file to a 500-line studyable sample, move on. It needs
**no Kaggle account**: the files are served straight from the authors' GitHub repository.

```bash
python -m revenant_ml.datasets.ransap_fetch fetch     # resumable; ~31 GB downloaded, ~60 MB kept
python -m revenant_ml.datasets.ransap_fetch status    # how many runs are done
python -m revenant_ml.datasets.ransap_fetch shrink    # reclaim any run left whole by an older run
python -m revenant_ml.train --models behaviour        # reads ml/data/ransap/.window_cache
```

A zipped trace is replaced by a plain `ata_write.csv` sample and the archive is deleted — 636 of the
1495 runs are zipped and average ~27 MB, so keeping them whole would cost ~17 GB and defeat the
point. `discover()` scans for the CSV first, so the run stays discoverable.

`discover()` still finds a truncated run and `trace_windows()` still serves its cache, so training
is unaffected. But `read_writes()` on a truncated run **raises `TruncatedTrace`** rather than
returning a fraction of the recording — if the window cache is ever cleared, training must fail
loudly instead of quietly reporting metrics for 500 lines per run. Re-fetch with
`fetch --only <run-dir-name>`.

Alternatively the whole dataset is on Kaggle
(<https://www.kaggle.com/datasets/hiranomanabu/ransap-2022-ransomware-behavioral-features/>);
unzip it into `ml/data/ransap/` so paths look like
`ml/data/ransap/dataset/original/win7-120gb-hdd/WannaCry/WannaCry-20200422_15-26-42/ata_write.csv`.

These are **storage access traces**, not binaries — the download contains no executable malware.

- Each run directory has `ata_write.csv` (sec, nsec, LBA, size, entropy) and `ata_read.csv`
  (no header rows). Only the **write side** is used, because those are the quantities the Windows
  agent can also observe for protected files.
- Per-second windows → features (`write_ops_log`, `write_bytes_log`, `mean_write_entropy`,
  `high_entropy_write_ratio`) → overlapping sequences (length 30, stride 15).
- Benign programs: AESCrypt, Excel, Firefox, SDelete, Zip. Everything else is a ransomware family.
- Split: the latest recording of each program is held out for test, then again for validation, so
  no sequence straddles the split.
- Source: <https://github.com/manabu-hirano/RanSAP> · CC BY-ND 4.0 (cite Hirano et al. 2022, 2019).
