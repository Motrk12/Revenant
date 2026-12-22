"""Prepare each dataset into train/val/test arrays and train + export the matching model.

Three models, matching CLAUDE.md:
  static     LightGBM over EMBER2024 PE features        benign / malware / ransomware
  network    LightGBM over CIC-IDS2017 corrected flows  benign + attack classes
  behaviour  GRU over RanSAP storage-write windows      benign / ransomware (in progress)

Every split is time-respecting: the test set is always recorded after the training set. A
``--smoke`` mode fills the same shapes with synthetic data (flagged ``synthetic: true`` in the model
card) so the pipeline, ONNX export and acceptance checks run without the multi-GB dataset downloads.
Smoke metrics are meaningless by construction and must never be reported as results.
"""

from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from revenant_ml import artifacts
from revenant_ml.config import (
    ARTIFACTS_DIR,
    BEHAVIOUR,
    BENIGN,
    NETWORK,
    SEED,
    STATIC,
)
from revenant_ml.models import gbm, sequence
from revenant_ml.splits import chronological_tail, latest_groups, temporal_split_per_class

SEQ_WINDOW_SECONDS = 1.0
SEQ_LENGTH = 30
SEQ_STRIDE = 15
VAL_FRACTION = 0.15


@dataclass
class Prepared:
    kind: str
    classes: list[str]
    X_train: np.ndarray
    y_train: np.ndarray
    X_val: np.ndarray
    y_val: np.ndarray
    X_test: np.ndarray
    y_test: np.ndarray
    input_shape: list
    benign_class: str = BENIGN
    input_name: str = "input"
    synthetic: bool = False
    card_extra: dict = field(default_factory=dict)


def _encode(classes: list[str], labels: np.ndarray) -> np.ndarray:
    index = {name: i for i, name in enumerate(classes)}
    return np.asarray([index[str(v)] for v in labels], dtype=np.int64)


def _ordered_classes(labels) -> list[str]:
    present = {str(v) for v in labels}
    others = sorted(present - {BENIGN})
    return ([BENIGN] if BENIGN in present else []) + others


# --------------------------------------------------------------------------- static (EMBER2024)
def prepare_static(data_root: Path | None = None) -> Prepared:
    from revenant_ml.datasets import ember

    X_train, y_train, _ = ember.load(data_root, "train")
    X_test, y_test, _ = ember.load(data_root, "test")  # already time-ordered by loader
    val = chronological_tail(len(y_train), VAL_FRACTION)
    return Prepared(
        kind=STATIC,
        classes=list(ember.CLASSES),
        X_train=X_train[~val],
        y_train=y_train[~val],
        X_val=X_train[val],
        y_val=y_train[val],
        X_test=X_test,
        y_test=y_test,
        input_shape=[None, X_train.shape[1]],
        card_extra={
            "dataset": "EMBER2024 (PE, feature version 3 / thrember)",
            "temporal_split": "train = first 52 weeks, test = last 12 weeks (dataset default)",
            "preprocessing": "thrember PEFeatureExtractor.process_raw_features on the raw record",
        },
    )


# --------------------------------------------------------------------------- network (CIC-IDS2017)
def prepare_network(data_root: Path | None = None) -> Prepared:
    from revenant_ml.datasets import cicids

    features, class_names, timestamps = cicids.load(data_root)
    order = np.argsort(timestamps.to_numpy(), kind="stable")
    X = cicids.clean_features(features.to_numpy()[order])
    class_names = class_names[order]
    ts = timestamps.to_numpy()[order]

    classes = _ordered_classes(class_names)
    y = _encode(classes, class_names)

    test_mask = temporal_split_per_class(ts, y, VAL_FRACTION)
    val_mask = temporal_split_per_class(ts[~test_mask], y[~test_mask], VAL_FRACTION)
    X_dev, y_dev = X[~test_mask], y[~test_mask]
    return Prepared(
        kind=NETWORK,
        classes=classes,
        X_train=X_dev[~val_mask],
        y_train=y_dev[~val_mask],
        X_val=X_dev[val_mask],
        y_val=y_dev[val_mask],
        X_test=X[test_mask],
        y_test=y[test_mask],
        input_shape=[None, X.shape[1]],
        card_extra={
            "dataset": "CIC-IDS2017 corrected (Liu, Engelen et al., 2022)",
            "temporal_split": "latest 15% of each class for test, then 15% for validation",
            "preprocessing": "drop flow-id columns; inf/NaN -> -1.0 (cicids.clean_features)",
            "feature_columns": [c for c in features.columns],
        },
    )


# --------------------------------------------------------------------------- behaviour (RanSAP)
def _sequences_for_traces(traces, cache_dir, rng) -> tuple[np.ndarray, np.ndarray]:
    from revenant_ml.datasets import ransap

    seqs, labels = [], []
    for trace in traces:
        windows = ransap.trace_windows(trace, SEQ_WINDOW_SECONDS, cache_dir)
        trace_seqs = ransap.sequences(windows, SEQ_LENGTH, SEQ_STRIDE)
        if len(trace_seqs):
            seqs.append(trace_seqs)
            labels.append(np.full(len(trace_seqs), trace.label, dtype=np.int64))
    if not seqs:
        return (
            np.zeros((0, SEQ_LENGTH, len(_RANSAP_FEATURES)), dtype=np.float32),
            np.zeros(0, dtype=np.int64),
        )
    X = np.concatenate(seqs)
    y = np.concatenate(labels)
    perm = rng.permutation(len(X))  # shuffle sequences within a split (traces stay unsplit)
    return X[perm], y[perm]


_RANSAP_FEATURES = (
    "write_ops_log",
    "write_bytes_log",
    "mean_write_entropy",
    "high_entropy_write_ratio",
)


def prepare_behaviour(data_root: Path | None = None) -> Prepared:
    from revenant_ml.config import DATA_DIR
    from revenant_ml.datasets import ransap

    traces = ransap.discover(data_root)
    cache_dir = Path(data_root or DATA_DIR / "ransap") / ".window_cache"
    rng = np.random.default_rng(SEED)

    keys = [t.key for t in traces]
    times = [t.recorded_at for t in traces]
    buckets = [t.bucket for t in traces]
    test_keys = latest_groups(keys, times, n_latest=1, per=buckets)
    train_traces = [t for t in traces if t.key not in test_keys]
    test_traces = [t for t in traces if t.key in test_keys]

    tr_keys = [t.key for t in train_traces]
    tr_times = [t.recorded_at for t in train_traces]
    tr_buckets = [t.bucket for t in train_traces]
    val_keys = latest_groups(tr_keys, tr_times, n_latest=1, per=tr_buckets)
    fit_traces = [t for t in train_traces if t.key not in val_keys]
    val_traces = [t for t in train_traces if t.key in val_keys]

    X_train, y_train = _sequences_for_traces(fit_traces, cache_dir, rng)
    X_val, y_val = _sequences_for_traces(val_traces, cache_dir, rng)
    X_test, y_test = _sequences_for_traces(test_traces, cache_dir, rng)
    return Prepared(
        kind=BEHAVIOUR,
        classes=[BENIGN, "ransomware"],
        X_train=X_train,
        y_train=y_train,
        X_val=X_val,
        y_val=y_val,
        X_test=X_test,
        y_test=y_test,
        input_shape=[None, SEQ_LENGTH, len(_RANSAP_FEATURES)],
        card_extra={
            "dataset": "RanSAP (Hirano et al.), write-side storage access",
            "temporal_split": "latest recording per program held out for test, then for validation",
            "window_seconds": SEQ_WINDOW_SECONDS,
            "sequence_length": SEQ_LENGTH,
            "sequence_stride": SEQ_STRIDE,
            "features": list(_RANSAP_FEATURES),
        },
    )


# --------------------------------------------------------------------------- smoke (synthetic)
def prepare_smoke(kind: str) -> Prepared:
    """Synthetic data of the right shape, with a benign/threat signal so training converges."""
    rng = np.random.default_rng(SEED)

    def blob(n_per_class, classes, n_features):
        xs, ys = [], []
        for i in range(len(classes)):
            centre = np.zeros(n_features, dtype=np.float32)
            centre[i % n_features] = 3.0 * i
            xs.append(rng.normal(centre, 1.0, size=(n_per_class, n_features)).astype(np.float32))
            ys.append(np.full(n_per_class, i, dtype=np.int64))
        X = np.concatenate(xs)
        y = np.concatenate(ys)
        perm = rng.permutation(len(X))
        return X[perm], y[perm]

    if kind == STATIC:
        classes, n_features = list(("benign", "malware", "ransomware")), 32
    elif kind == NETWORK:
        classes, n_features = [BENIGN, "portscan", "dos", "brute_force"], 24
    elif kind == BEHAVIOUR:
        classes, n_features = [BENIGN, "ransomware"], len(_RANSAP_FEATURES)
    else:
        raise ValueError(f"unknown kind {kind}")

    if kind == BEHAVIOUR:
        def seq_blob(n):
            X2, y = blob(n, classes, n_features)
            steps = rng.normal(0.0, 0.1, size=(len(X2), SEQ_LENGTH, n_features)).astype(np.float32)
            X3 = steps + X2[:, None, :]
            return X3.astype(np.float32), y
        X_train, y_train = seq_blob(300)
        X_val, y_val = seq_blob(80)
        X_test, y_test = seq_blob(80)
        input_shape = [None, SEQ_LENGTH, n_features]
    else:
        X_train, y_train = blob(300, classes, n_features)
        X_val, y_val = blob(80, classes, n_features)
        X_test, y_test = blob(80, classes, n_features)
        input_shape = [None, n_features]

    return Prepared(
        kind=kind,
        classes=classes,
        X_train=X_train,
        y_train=y_train,
        X_val=X_val,
        y_val=y_val,
        X_test=X_test,
        y_test=y_test,
        input_shape=input_shape,
        synthetic=True,
        card_extra={"warning": "SYNTHETIC smoke data — metrics are meaningless"},
    )


PREPARERS = {STATIC: prepare_static, NETWORK: prepare_network, BEHAVIOUR: prepare_behaviour}


def prepare(kind: str, data_root: Path | None = None, smoke: bool = False) -> Prepared:
    if smoke:
        return prepare_smoke(kind)
    return PREPARERS[kind](data_root)


def train_and_export(prepared: Prepared, artifacts_dir: Path | None = None) -> Path:
    """Train the model for ``prepared.kind``, export ONNX, save the model card + held-out test."""
    directory = artifacts.model_dir(Path(artifacts_dir or ARTIFACTS_DIR), prepared.kind)
    n_features = prepared.input_shape[-1]

    if prepared.kind in (STATIC, NETWORK):
        model = gbm.train(prepared.X_train, prepared.y_train, prepared.X_val, prepared.y_val)
        gbm.export_onnx(model, n_features, directory / artifacts.MODEL_FILE)
    elif prepared.kind == BEHAVIOUR:
        model = sequence.train(
            prepared.X_train,
            prepared.y_train,
            prepared.X_val,
            prepared.y_val,
            n_classes=len(prepared.classes),
        )
        sequence.export_onnx(
            model, prepared.input_shape[1], n_features, directory / artifacts.MODEL_FILE
        )
    else:
        raise ValueError(f"unknown kind {prepared.kind}")

    artifacts.write_card(
        directory,
        {
            "kind": prepared.kind,
            "version": artifacts.new_version(),
            "classes": prepared.classes,
            "benign_class": prepared.benign_class,
            "input_name": prepared.input_name,
            "input_shape": prepared.input_shape,
            "output_name": "probabilities",
            "n_train": int(len(prepared.y_train)),
            "n_test": int(len(prepared.y_test)),
            "synthetic": prepared.synthetic,
            **prepared.card_extra,
        },
    )
    artifacts.write_test_set(directory, prepared.X_test, prepared.y_test)
    return directory
