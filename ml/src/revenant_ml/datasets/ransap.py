"""RanSAP storage access patterns (Hirano et al.) for the behavioural sequence model.

Layout: <root>/dataset/<original|extra>/<config>/<Program>/<Program>-<YYYYMMDD_HH-MM-SS>/
with the write trace as either ata_write.csv or ata_write.zip (some runs are stored zipped) —
columns sec, nsec, LBA, size, entropy #1, entropy #2 — and an ata_read counterpart. No header rows.
Each run directory is one recording of one program.

Features are computed per fixed time window and deliberately restricted to the *write side*,
because those are the quantities the Windows agent can also observe for protected files
(bytes and operations written, entropy of what was written). See ml/DATASETS.md for the mapping
and its limitations.
"""

import re
import zipfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd

from revenant_ml.config import DATA_DIR

WRITE_CSV = "ata_write.csv"
WRITE_ZIP = "ata_write.zip"
_WRITE_COLUMNS = ["sec", "nsec", "lba", "size", "entropy", "entropy2"]

# The write side of RanSAP is ~31 GB, so the fetcher (ransap_fetch.py) computes a run's window
# features, caches them, then truncates the raw trace to a small studyable sample and drops this
# marker beside it. `discover()` still finds the run and `trace_windows()` still serves the cache —
# but reading a truncated trace must FAIL, or a cleared cache would silently train the behaviour
# model on a fraction of each recording and report metrics for it. See ml/DATASETS.md.
TRUNCATED_MARKER = ".truncated"

BENIGN_PROGRAMS = frozenset({"aescrypt", "excel", "firefox", "sdelete", "zip"})
FEATURES = (
    "write_ops_log",  # log1p(write operations per second)
    "write_bytes_log",  # log1p(bytes written per second)
    "mean_write_entropy",  # mean normalised Shannon entropy of written blocks, 0..1
    "high_entropy_write_ratio",  # share of writes with normalised entropy >= 0.9
)
HIGH_ENTROPY = 0.9
_RUN_RE = re.compile(r"^(?P<program>.+)-(?P<ts>\d{8}_\d{2}-\d{2}-\d{2})$")


class TruncatedTrace(RuntimeError):
    """Raised when a run's full write trace was deleted and its window cache is gone too."""


@dataclass(frozen=True)
class Trace:
    path: Path
    config: str  # e.g. original/win7-120gb-hdd
    program: str  # e.g. WannaCry-largefiles
    family: str  # e.g. WannaCry
    recorded_at: datetime
    label: int  # 0 benign, 1 ransomware

    @property
    def key(self) -> str:
        return f"{self.config}/{self.path.name}"

    @property
    def bucket(self) -> str:
        return f"{self.config}/{self.program}"


def write_trace_path(run_dir: Path) -> Path | None:
    """The write trace for a run: the plain CSV if present, else the zipped CSV, else None."""
    csv = run_dir / WRITE_CSV
    if csv.exists():
        return csv
    zip_path = run_dir / WRITE_ZIP
    return zip_path if zip_path.exists() else None


def discover(root: Path | None = None) -> list[Trace]:
    root = Path(root or DATA_DIR / "ransap")
    # A run may store its write trace as ata_write.csv or ata_write.zip; keep one per run directory.
    run_dirs: dict[Path, Path] = {}
    for pattern in (WRITE_CSV, WRITE_ZIP):
        for source in root.rglob(pattern):
            run_dirs.setdefault(source.parent, source)  # CSV wins (scanned first)

    traces = []
    for run_dir in sorted(run_dirs):
        match = _RUN_RE.match(run_dir.name)
        if not match:
            continue
        program = run_dir.parent.name
        family = program.split("-")[0]
        config = run_dir.parent.parent.relative_to(root).as_posix().removeprefix("dataset/")
        traces.append(
            Trace(
                path=run_dir,
                config=config,
                program=program,
                family=family,
                recorded_at=datetime.strptime(match["ts"], "%Y%m%d_%H-%M-%S"),
                label=0 if family.lower() in BENIGN_PROGRAMS else 1,
            )
        )
    if not traces:
        raise FileNotFoundError(f"no RanSAP traces under {root} — see ml/DATASETS.md")
    return traces


def read_writes(trace_dir: Path) -> pd.DataFrame:
    """Read a run's write trace, whether it is stored as ata_write.csv or ata_write.zip."""
    source = write_trace_path(trace_dir)
    if source is None:
        raise FileNotFoundError(f"no {WRITE_CSV} or {WRITE_ZIP} in {trace_dir}")
    if (trace_dir / TRUNCATED_MARKER).exists():
        raise TruncatedTrace(
            f"{trace_dir} holds only a sample of its write trace (the full file was deleted to "
            f"save disk) and its window cache is missing. Re-fetch it:\n"
            f"  python -m revenant_ml.datasets.ransap_fetch fetch --only {trace_dir.name}"
        )
    read_kwargs = dict(header=None, names=_WRITE_COLUMNS, usecols=[0, 1, 2, 3, 4])
    if source.suffix == ".zip":
        with zipfile.ZipFile(source) as archive:
            member = next(n for n in archive.namelist() if n.endswith(".csv"))
            with archive.open(member) as handle:
                frame = pd.read_csv(handle, **read_kwargs)
    else:
        frame = pd.read_csv(source, **read_kwargs)
    frame["t"] = frame["sec"] + frame["nsec"] / 1e9
    return frame


def window_features(writes: pd.DataFrame, window_seconds: float = 1.0) -> np.ndarray:
    """Aggregate write records into per-window feature rows, shape (n_windows, len(FEATURES))."""
    if writes.empty:
        return np.zeros((0, len(FEATURES)), dtype=np.float32)
    entropy = writes["entropy"].to_numpy(dtype=np.float64)
    if np.nanmax(entropy) > 1.0:  # bits per byte -> normalised
        entropy = entropy / 8.0
    entropy = np.clip(np.nan_to_num(entropy, nan=0.0), 0.0, 1.0)

    t = writes["t"].to_numpy() if "t" in writes else (
        writes["sec"].to_numpy(dtype=np.float64) + writes["nsec"].to_numpy(dtype=np.float64) / 1e9
    )
    bins = ((t - t.min()) // window_seconds).astype(np.int64)
    n = int(bins.max()) + 1
    ops = np.bincount(bins, minlength=n).astype(np.float64)
    size = np.bincount(bins, weights=writes["size"].to_numpy(dtype=np.float64), minlength=n)
    ent_sum = np.bincount(bins, weights=entropy, minlength=n)
    high = np.bincount(bins, weights=(entropy >= HIGH_ENTROPY).astype(np.float64), minlength=n)

    with np.errstate(invalid="ignore", divide="ignore"):
        mean_entropy = np.where(ops > 0, ent_sum / ops, 0.0)
        high_ratio = np.where(ops > 0, high / ops, 0.0)
    features = np.column_stack(
        [
            np.log1p(ops / window_seconds),
            np.log1p(size / window_seconds),
            mean_entropy,
            high_ratio,
        ]
    )
    return features.astype(np.float32)


def sequences(
    windows: np.ndarray, length: int, stride: int, skip_idle: bool = True
) -> np.ndarray:
    """Slice (n_windows, F) into overlapping (n_seq, length, F) sequences."""
    if len(windows) < length:
        return np.zeros((0, length, windows.shape[1]), dtype=np.float32)
    starts = range(0, len(windows) - length + 1, stride)
    seqs = np.stack([windows[s : s + length] for s in starts])
    if skip_idle:
        seqs = seqs[seqs[:, :, 0].sum(axis=1) > 0]
    return seqs.astype(np.float32)


def trace_windows(trace: Trace, window_seconds: float, cache_dir: Path | None = None) -> np.ndarray:
    """Window features for one trace, cached as .npy next to the data (reading is the slow part)."""
    cache = None
    if cache_dir is not None:
        cache = cache_dir / f"{trace.key.replace('/', '__')}__w{window_seconds:g}.npy"
        if cache.exists():
            return np.load(cache)
    windows = window_features(read_writes(trace.path), window_seconds)
    if cache is not None:
        cache.parent.mkdir(parents=True, exist_ok=True)
        np.save(cache, windows)
    return windows
