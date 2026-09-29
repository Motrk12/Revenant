"""Time-respecting train/test splits.

The rule for every dataset: a model is always tested on samples recorded *after* the samples it
learned from, so it can never peek at the future.
"""

import numpy as np


def temporal_split_per_class(
    timestamps: np.ndarray, labels: np.ndarray, test_fraction: float
) -> np.ndarray:
    """Return a boolean test mask: the latest `test_fraction` of each class, by timestamp.

    Used when classes live in disjoint time ranges (CIC-IDS2017 runs each attack on one day), where
    a single global cut-off would leave some classes entirely in train or entirely in test.
    """
    if not 0 < test_fraction < 1:
        raise ValueError("test_fraction must be between 0 and 1")
    timestamps = np.asarray(timestamps)
    labels = np.asarray(labels)
    test = np.zeros(len(labels), dtype=bool)
    for label in np.unique(labels):
        idx = np.flatnonzero(labels == label)
        order = idx[np.argsort(timestamps[idx], kind="stable")]
        n_test = int(round(len(order) * test_fraction))
        if n_test:
            test[order[len(order) - n_test :]] = True
    return test


def latest_groups(
    group_keys: list[str], group_times: list, n_latest: int, per: list[str]
) -> set[str]:
    """Pick the `n_latest` most recent groups within each `per` bucket.

    Used for RanSAP, where each recording (group) belongs to one program (bucket): the most recent
    recordings of every program are held out whole, so windows of one recording never straddle
    train and test.
    """
    buckets: dict[str, list[tuple]] = {}
    for key, time, bucket in zip(group_keys, group_times, per, strict=True):
        buckets.setdefault(bucket, []).append((time, key))
    chosen: set[str] = set()
    for members in buckets.values():
        members.sort()
        chosen.update(key for _, key in members[-n_latest:])
    return chosen


def chronological_tail(n: int, fraction: float) -> np.ndarray:
    """Boolean mask selecting the last `fraction` of n time-ordered rows (validation holdout)."""
    mask = np.zeros(n, dtype=bool)
    n_tail = max(1, int(round(n * fraction))) if n else 0
    mask[n - n_tail :] = True
    return mask
