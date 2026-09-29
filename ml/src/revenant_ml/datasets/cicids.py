"""CIC-IDS2017, corrected version (Engelen et al.), for the network-flow classifier.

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
    """Return (features, class names per row, timestamps) for every kept flow in the dataset."""
    root = Path(root or DATA_DIR / "cicids2017")
    frames = []
    for source in _csv_sources(root):
        frame = _read(source)
        frame.columns = [c.strip() for c in frame.columns]
        frames.append(frame)
    data = pd.concat(frames, ignore_index=True)

    classes = data["Label"].astype(str).map(lambda raw: map_label(raw, attempted))
    keep = classes.notna().to_numpy()
    data = data.loc[keep].reset_index(drop=True)
    classes = classes[keep].to_numpy(dtype=object)

    timestamps = pd.to_datetime(data["Timestamp"], errors="coerce")
    features = data.drop(columns=[c for c in NON_FEATURE_COLUMNS if c in data.columns])
    features = features.apply(pd.to_numeric, errors="coerce").astype(np.float32)
    return features, classes, timestamps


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
