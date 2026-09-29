"""EMBER2024 static PE features (Joyce et al.) for the static classifier.

EMBER2024 ships *features and metadata only* (JSONL, one record per file) — never binaries.
thrember (installed with `pip install -e "ml[ember]"`) downloads the data and turns each raw record
into the EMBER v3 feature vector.

The full PE split is ~44 GB of JSONL, which does not fit a laptop's RAM once vectorised, so
`vectorize` streams the files and keeps a reproducible random sample (all rows tagged ransomware
are kept in the training sample, since that class is rare). The official temporal split is used
as-is: train = first 52 weeks, test = last 12 weeks.
"""

import argparse
import json
import random
import sys
from pathlib import Path

import numpy as np

from revenant_ml.config import DATA_DIR, SEED

CLASSES = ("benign", "malware", "ransomware")
PE_TYPES = ("Win32", "Win64", "Dot_Net")
UNLABELED = -1


def label_record(record: dict) -> int:
    """benign=0, malware=1, ransomware=2 (malicious and tagged with a ransomware behaviour)."""
    label = record.get("label")
    if label is None:
        return UNLABELED
    if int(label) == 0:
        return 0
    tags = record.get("behavior") or []
    if isinstance(tags, str):
        tags = [tags]
    return 2 if any("ransom" in str(tag).lower() for tag in tags) else 1


def jsonl_files(root: Path, subset: str) -> list[Path]:
    files = [
        p
        for p in sorted(root.glob("*.jsonl"))
        if subset in p.name and any(t in p.name for t in PE_TYPES)
    ]
    if not files:
        raise FileNotFoundError(f"no EMBER2024 PE '{subset}' JSONL in {root} — see ml/DATASETS.md")
    return files


def vectorize(
    root: Path | None = None,
    subset: str = "train",
    sample_rate: float = 0.1,
    keep_all_ransomware: bool = True,
    seed: int = SEED,
) -> Path:
    """Stream `subset` JSONL, sample rows, save X/y/dates to <root>/revenant_<subset>.npz."""
    import thrember  # optional dependency: pip install -e "ml[ember]"

    root = Path(root or DATA_DIR / "ember2024")
    extractor = thrember.PEFeatureExtractor()
    rng = random.Random(f"{seed}-{subset}")
    xs, ys, dates = [], [], []
    for path in jsonl_files(root, subset):
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                sampled = rng.random() < sample_rate
                maybe_ransom = keep_all_ransomware and "ransom" in line.lower()
                if not (sampled or maybe_ransom):
                    continue
                record = json.loads(line)
                y = label_record(record)
                if y == UNLABELED or not (sampled or y == 2):
                    continue
                xs.append(np.asarray(extractor.process_raw_features(record), dtype=np.float32))
                ys.append(y)
                dates.append(str(record.get("first_submission_date", "")))
        print(f"  {path.name}: {len(ys)} rows so far")
    out = root / f"revenant_{subset}.npz"
    np.savez(
        out,
        X=np.stack(xs),
        y=np.asarray(ys, dtype=np.int8),
        first_submission_date=np.asarray(dates),
    )
    return out


def load(
    root: Path | None = None, subset: str = "train"
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    root = Path(root or DATA_DIR / "ember2024")
    path = root / f"revenant_{subset}.npz"
    if not path.exists():
        raise FileNotFoundError(
            f"{path} missing — run python -m revenant_ml.datasets.ember vectorize (see DATASETS.md)"
        )
    with np.load(path, allow_pickle=False) as data:
        order = np.argsort(data["first_submission_date"], kind="stable")
        dates = data["first_submission_date"][order]
        return data["X"][order], data["y"][order].astype(np.int64), dates


def download(root: Path | None = None) -> None:
    import thrember

    root = Path(root or DATA_DIR / "ember2024")
    root.mkdir(parents=True, exist_ok=True)
    for split in ("train", "test"):
        thrember.download_dataset(str(root), split=split, file_type="PE")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="EMBER2024 dataset helper")
    parser.add_argument("command", choices=["download", "vectorize"])
    parser.add_argument("--root", type=Path, default=None)
    parser.add_argument("--train-sample-rate", type=float, default=0.1)
    parser.add_argument("--test-sample-rate", type=float, default=0.1)
    args = parser.parse_args(argv)
    if args.command == "download":
        download(args.root)
        return 0
    for subset, rate, keep_ransomware in (
        ("train", args.train_sample_rate, True),
        ("test", args.test_sample_rate, False),  # test keeps the natural class balance
    ):
        print(f"vectorizing {subset}")
        print(f"  wrote {vectorize(args.root, subset, rate, keep_ransomware)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
