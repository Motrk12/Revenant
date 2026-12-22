"""CIC-IDS2017, corrected version (Liu, Engelen et al., IEEE CNS 2022), for the network-flow classifier.

Input: ml/data/cicids2017/ containing CICIDS2017_improved.zip or its extracted day CSVs
(monday.csv ... friday.csv). Each row is one flow from the fixed CICFlowMeter with 91 columns,
including `Label` and `Attempted Category`.

Labels are grouped into the classes the control unit responds to. Flows labelled "... - Attempted"
are attack traffic that carried no malicious payload; they are dropped by default (the dataset
authors' recommendation is to not treat them as successful attacks).
"""

import argparse
import re
import sys
import urllib.request
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd

from revenant_ml.config import BENIGN, DATA_DIR

DOWNLOAD_URL = (
    "https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip"
)
DAY_FILES = ("monday.csv", "tuesday.csv", "wednesday.csv", "thursday.csv", "friday.csv")

# Columns that identify a flow rather than describe its behaviour. Keeping them would let a model
# memorise the lab's IP plan instead of learning traffic patterns.
NON_FEATURE_COLUMNS = (
    "id",
    "Flow ID",
    "Src IP",
    "Src Port",
    "Dst IP",
    "Timestamp",
    "Label",
    "Attempted Category",
)

# Model class -> dataset labels (compared case-insensitively, whitespace-normalised).
LABEL_GROUPS: dict[str, tuple[str, ...]] = {
    BENIGN: ("BENIGN",),
    "portscan": ("PortScan", "Infiltration - Portscan"),
    "brute_force": ("FTP-Patator", "SSH-Patator", "Web Attack - Brute Force"),
    "dos": ("DoS Hulk", "DoS GoldenEye", "DoS Slowloris", "DoS Slowhttptest", "DDoS"),
    "botnet": ("Botnet", "Bot"),
    "web_attack": ("Web Attack - XSS", "Web Attack - SQL Injection"),
    "infiltration": ("Infiltration",),
    "heartbleed": ("Heartbleed",),
}
ATTEMPTED_SUFFIX = " - attempted"


def _normalise(label: str) -> str:
    return re.sub(r"\s+", " ", label.strip()).lower()


_LABEL_TO_GROUP = {_normalise(raw): group for group, raws in LABEL_GROUPS.items() for raw in raws}


def map_label(label: str, attempted: str = "drop") -> str | None:
    """Map a dataset label to its model class; None means the row is dropped."""
    norm = _normalise(label)
    if norm.endswith(ATTEMPTED_SUFFIX):
        if attempted == "drop":
            return None
        if attempted == BENIGN:
            return BENIGN
        raise ValueError(f"unknown attempted policy: {attempted}")
    try:
        return _LABEL_TO_GROUP[norm]
    except KeyError:
        raise ValueError(f"unmapped CIC-IDS2017 label: {label!r}") from None


def _csv_sources(root: Path) -> list:
    csvs = [root / name for name in DAY_FILES if (root / name).is_file()]
    if csvs:
        return csvs
    zips = sorted(root.glob("*.zip"))
    if not zips:
        raise FileNotFoundError(
            f"no CIC-IDS2017 CSVs or zip in {root} — see ml/DATASETS.md"
        )
    archive = zipfile.ZipFile(zips[0])
    members = [n for n in archive.namelist() if Path(n).name.lower() in DAY_FILES]
    return [(archive, name) for name in sorted(members)]


def _read(source, usecols=None) -> pd.DataFrame:
    if isinstance(source, tuple):
        archive, name = source
        with archive.open(name) as handle:
            return pd.read_csv(handle, usecols=usecols, low_memory=False)
    return pd.read_csv(source, usecols=usecols, low_memory=False)


def load(
    root: Path | None = None, attempted: str = "drop"
) -> tuple[pd.DataFrame, np.ndarray, pd.Series]:
    """Return (features, class names per row, timestamps) for every kept flow in the dataset.

    Day files are processed one at a time and shrunk to float32 before being joined, and the text
    identifier columns are never loaded, so peak memory stays near the size of the final array
    (~0.7 GB for the full dataset) instead of the raw CSV table.
    """
    root = Path(root or DATA_DIR / "cicids2017")
    features, classes, timestamps, columns = [], [], [], None
    for source in _csv_sources(root):
        frame = _read(source, usecols=lambda c: c.strip() not in _SKIPPED_AT_READ)
        frame.columns = [c.strip() for c in frame.columns]

        mapped = frame["Label"].astype(str).map(lambda raw: map_label(raw, attempted))
        keep = mapped.notna().to_numpy()
        dropped = [c for c in NON_FEATURE_COLUMNS if c in frame.columns]
        day = frame.loc[keep].drop(columns=dropped)
        if columns is None:
            columns = list(day.columns)
        elif list(day.columns) != columns:
            raise ValueError(f"feature columns differ in {source}")

        features.append(day.apply(pd.to_numeric, errors="coerce").to_numpy(dtype=np.float32))
        classes.append(mapped[keep].to_numpy(dtype=object))
        timestamps.append(pd.to_datetime(frame.loc[keep, "Timestamp"], errors="coerce").to_numpy())
        del frame, day

    X = pd.DataFrame(np.concatenate(features), columns=columns, copy=False)
    return X, np.concatenate(classes), pd.Series(np.concatenate(timestamps))


# Identifier columns dropped while reading (never needed, and they are the bulk of the text memory).
_SKIPPED_AT_READ = frozenset(
    {"id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Attempted Category"}
)


def clean_features(values: np.ndarray) -> np.ndarray:
    """Flow meters emit inf/NaN for zero-duration flows; map them to a -1 sentinel (the same
    transform is applied at inference, see model_card['nan_value'])."""
    return np.nan_to_num(values.astype(np.float32), nan=-1.0, posinf=-1.0, neginf=-1.0)


def download(root: Path | None = None) -> Path:
    root = Path(root or DATA_DIR / "cicids2017")
    root.mkdir(parents=True, exist_ok=True)
    target = root / "CICIDS2017_improved.zip"
    if target.exists():
        print(f"already downloaded: {target}")
        return target
    partial = target.with_suffix(".zip.part")
    print(f"downloading {DOWNLOAD_URL} (~344 MB) -> {target}")
    urllib.request.urlretrieve(DOWNLOAD_URL, partial)
    partial.rename(target)
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CIC-IDS2017 (corrected) dataset helper")
    parser.add_argument("command", choices=["download", "summary"])
    parser.add_argument("--root", type=Path, default=None)
    args = parser.parse_args(argv)
    if args.command == "download":
        download(args.root)
        return 0
    features, classes, timestamps = load(args.root)
    print(f"{len(classes)} flows, {features.shape[1]} features, "
          f"{timestamps.min()} .. {timestamps.max()}")
    print(pd.Series(classes).value_counts().to_string())
    return 0


if __name__ == "__main__":
    sys.exit(main())
