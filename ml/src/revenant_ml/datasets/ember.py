"""EMBER2024 static PE features (Joyce et al.) for the static classifier.

EMBER2024 ships *features and metadata only* (JSONL, one record per file) — never binaries.
thrember (installed with `pip install -e "ml[ember]"`) turns each raw record into the EMBER v3
feature vector (2568 values).

The full PE split is ~46 GB of JSONL, which does not fit a laptop's disk comfortably or its RAM once
vectorised. So the data is processed **one archive at a time**: download an archive, read its JSONL
straight out of the zip (no unpacking), keep a reproducible random sample, and save that sample as a
small chunk. Every row tagged ransomware is kept in the training sample, since that class is rare.
Deleting an archive once its chunk exists is a separate, manual step — nothing here deletes data.

The official temporal split is used as-is: train = first 52 weeks, test = last 12 weeks.

    python -m revenant_ml.datasets.ember fetch Dot_Net_train.zip  # download + vectorize one
    python -m revenant_ml.datasets.ember status                   # done / safe to delete
    python -m revenant_ml.datasets.ember combine                  # chunks -> revenant_*.npz
"""

import argparse
import io
import json
import random
import sys
import zipfile
from collections.abc import Iterable
from pathlib import Path

import numpy as np

from revenant_ml.config import DATA_DIR, SEED

CLASSES = ("benign", "malware", "ransomware")
PE_TYPES = ("Win32", "Win64", "Dot_Net")
SUBSETS = ("train", "test")
UNLABELED = -1
HF_REPO = "joyce8/EMBER2024"

# Default sampling. Train keeps 10% of rows plus every ransomware row; test keeps 25% of rows
# with the natural class balance. Both cover all weeks of their split.
DEFAULT_RATES = {"train": 0.10, "test": 0.25}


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


def _sample_lines(
    lines: Iterable[str],
    rng: random.Random,
    extractor,
    sample_rate: float,
    keep_all_ransomware: bool,
) -> tuple[list[np.ndarray], list[int], list[str], int]:
    """Sample and vectorise raw JSONL lines. Returns (xs, ys, dates, lines_seen)."""
    xs, ys, dates, seen = [], [], [], 0
    for line in lines:
        seen += 1
        sampled = rng.random() < sample_rate
        # Cheap substring pre-check so only candidate lines pay for a JSON parse.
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
    return xs, ys, dates, seen


def _extractor():
    import thrember  # optional dependency: pip install -e "ml[ember]"

    return thrember.PEFeatureExtractor()


def _save(path: Path, xs, ys, dates, **meta) -> Path:
    width = xs[0].shape[0] if xs else 0
    np.savez(
        path,
        X=np.stack(xs) if xs else np.zeros((0, width), dtype=np.float32),
        y=np.asarray(ys, dtype=np.int8),
        first_submission_date=np.asarray(dates),
        **{k: np.asarray(v) for k, v in meta.items()},
    )
    return path


# --------------------------------------------------------------------------- one archive at a time
def archive_names(subset: str) -> list[str]:
    return [f"{t}_{subset}.zip" for t in PE_TYPES]


def chunk_path(root: Path, archive: str) -> Path:
    return root / "chunks" / archive.replace(".zip", ".npz")


def download_archive(archive: str, root: Path | None = None) -> Path:
    """Download one EMBER2024 archive from Hugging Face into <root> (resumes if interrupted)."""
    from huggingface_hub import hf_hub_download  # installed with thrember

    root = Path(root or DATA_DIR / "ember2024")
    root.mkdir(parents=True, exist_ok=True)
    return Path(
        hf_hub_download(repo_id=HF_REPO, filename=archive, repo_type="dataset", local_dir=root)
    )


def vectorize_archive(
    zip_path: Path,
    subset: str,
    sample_rate: float,
    keep_all_ransomware: bool,
    seed: int = SEED,
    extractor=None,
    root: Path | None = None,
) -> Path:
    """Read every .jsonl member straight out of `zip_path`, sample, and save one chunk .npz."""
    zip_path = Path(zip_path)
    root = Path(root or zip_path.parent)
    extractor = extractor or _extractor()
    rng = random.Random(f"{seed}-{zip_path.name}")
    xs, ys, dates, seen = [], [], [], 0
    with zipfile.ZipFile(zip_path) as archive:
        members = sorted(n for n in archive.namelist() if n.endswith(".jsonl"))
        for member in members:
            with archive.open(member) as raw:
                lines = io.TextIOWrapper(raw, encoding="utf-8")
                mx, my, md, n = _sample_lines(
                    lines, rng, extractor, sample_rate, keep_all_ransomware
                )
            xs += mx
            ys += my
            dates += md
            seen += n
            print(f"  {member}: kept {len(ys)} of {seen} rows so far", flush=True)
    out = chunk_path(root, zip_path.name)
    out.parent.mkdir(parents=True, exist_ok=True)
    return _save(
        out, xs, ys, dates,
        subset=subset, sample_rate=sample_rate, keep_all_ransomware=keep_all_ransomware,
        rows_seen=seen,
    )


def status(root: Path | None = None) -> list[dict]:
    root = Path(root or DATA_DIR / "ember2024")
    rows = []
    for subset in SUBSETS:
        for archive in archive_names(subset):
            zip_file = root / archive
            chunk = chunk_path(root, archive)
            rows.append(
                {
                    "archive": archive,
                    "zip_gb": (
                        round(zip_file.stat().st_size / 1e9, 2) if zip_file.exists() else None
                    ),
                    "chunk_done": chunk.exists(),
                    "safe_to_delete_zip": zip_file.exists() and chunk.exists(),
                }
            )
    return rows


def combine(root: Path | None = None, subset: str = "train") -> Path:
    """Concatenate the per-archive chunks of `subset` into revenant_<subset>.npz."""
    root = Path(root or DATA_DIR / "ember2024")
    missing = [a for a in archive_names(subset) if not chunk_path(root, a).exists()]
    if missing:
        raise FileNotFoundError(f"chunks missing for {missing}; run `fetch` for them first")
    xs, ys, dates = [], [], []
    for archive in archive_names(subset):
        with np.load(chunk_path(root, archive), allow_pickle=False) as chunk:
            xs.append(chunk["X"])
            ys.append(chunk["y"])
            dates.append(chunk["first_submission_date"])
    out = root / f"revenant_{subset}.npz"
    np.savez(
        out,
        X=np.concatenate(xs),
        y=np.concatenate(ys),
        first_submission_date=np.concatenate(dates),
    )
    return out


# ----------------------------------------------------------------------- already-extracted JSONL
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
    """Sample extracted `subset` JSONL files into <root>/revenant_<subset>.npz (thrember layout)."""
    root = Path(root or DATA_DIR / "ember2024")
    extractor = _extractor()
    rng = random.Random(f"{seed}-{subset}")
    xs, ys, dates = [], [], []
    for path in jsonl_files(root, subset):
        with path.open("r", encoding="utf-8") as handle:
            mx, my, md, _ = _sample_lines(handle, rng, extractor, sample_rate, keep_all_ransomware)
        xs += mx
        ys += my
        dates += md
        print(f"  {path.name}: {len(ys)} rows so far")
    return _save(root / f"revenant_{subset}.npz", xs, ys, dates)


def load(
    root: Path | None = None, subset: str = "train"
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    root = Path(root or DATA_DIR / "ember2024")
    path = root / f"revenant_{subset}.npz"
    if not path.exists():
        raise FileNotFoundError(
            f"{path} missing — fetch the archives and run `combine` (see ml/DATASETS.md)"
        )
    with np.load(path, allow_pickle=False) as data:
        order = np.argsort(data["first_submission_date"], kind="stable")
        dates = data["first_submission_date"][order]
        return data["X"][order], data["y"][order].astype(np.int64), dates


def download(root: Path | None = None) -> None:
    """Download and unpack every PE archive at once via thrember (needs ~60 GB free)."""
    import thrember

    root = Path(root or DATA_DIR / "ember2024")
    root.mkdir(parents=True, exist_ok=True)
    for split in SUBSETS:
        thrember.download_dataset(str(root), split=split, file_type="PE")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="EMBER2024 dataset helper")
    parser.add_argument(
        "command", choices=["fetch", "status", "combine", "download", "vectorize"]
    )
    parser.add_argument("archive", nargs="?", help="for fetch: e.g. Win64_train.zip")
    parser.add_argument("--root", type=Path, default=None)
    parser.add_argument("--sample-rate", type=float, default=None)
    args = parser.parse_args(argv)
    root = Path(args.root or DATA_DIR / "ember2024")

    if args.command == "fetch":
        if not args.archive:
            parser.error("fetch needs an archive name, e.g. Dot_Net_train.zip")
        subset = "train" if "_train" in args.archive else "test"
        rate = args.sample_rate if args.sample_rate is not None else DEFAULT_RATES[subset]
        zip_path = download_archive(args.archive, root)
        print(f"downloaded {zip_path} ({zip_path.stat().st_size / 1e9:.2f} GB); vectorizing...")
        out = vectorize_archive(zip_path, subset, rate, keep_all_ransomware=(subset == "train"))
        print(f"wrote {out}. The archive was NOT deleted.")
    elif args.command == "status":
        for row in status(root):
            print(row)
    elif args.command == "combine":
        for subset in SUBSETS:
            print(f"wrote {combine(root, subset)}")
    elif args.command == "download":
        download(root)
    else:
        for subset in SUBSETS:
            rate = args.sample_rate if args.sample_rate is not None else DEFAULT_RATES[subset]
            print(f"wrote {vectorize(root, subset, rate, keep_all_ransomware=(subset == 'train'))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
