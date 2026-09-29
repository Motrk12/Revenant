import numpy as np

from revenant_ml.splits import chronological_tail, latest_groups, temporal_split_per_class


def test_temporal_split_takes_latest_per_class():
    # class 0 at times 0..3, class 1 at times 10..13
    timestamps = np.array([0, 1, 2, 3, 10, 11, 12, 13])
    labels = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    test = temporal_split_per_class(timestamps, labels, test_fraction=0.5)
    # newest half of each class -> indices 2,3 (class 0) and 6,7 (class 1)
    assert list(np.flatnonzero(test)) == [2, 3, 6, 7]


def test_temporal_split_is_order_independent():
    rng = np.random.default_rng(0)
    timestamps = np.arange(20)
    labels = np.array([0] * 10 + [1] * 10)
    perm = rng.permutation(20)
    base = temporal_split_per_class(timestamps, labels, 0.3)
    shuffled = temporal_split_per_class(timestamps[perm], labels[perm], 0.3)
    assert set(np.flatnonzero(base)) == set(perm[np.flatnonzero(shuffled)])


def test_latest_groups_picks_most_recent_per_bucket():
    keys = ["a1", "a2", "a3", "b1", "b2"]
    times = [1, 2, 3, 5, 4]
    buckets = ["a", "a", "a", "b", "b"]
    chosen = latest_groups(keys, times, n_latest=1, per=buckets)
    assert chosen == {"a3", "b1"}


def test_chronological_tail_selects_end():
    mask = chronological_tail(10, 0.2)
    assert list(np.flatnonzero(mask)) == [8, 9]
