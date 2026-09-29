import numpy as np
import pandas as pd
import pytest

from revenant_ml.datasets import cicids, ransap


@pytest.mark.parametrize(
    "label,expected",
    [
        ("BENIGN", "benign"),
        ("PortScan", "portscan"),
        ("Infiltration - Portscan", "portscan"),
        ("DoS Hulk", "dos"),
        ("DDoS", "dos"),
        ("FTP-Patator", "brute_force"),
        ("Web Attack - Brute Force", "brute_force"),
        ("Bot", "botnet"),
        ("  ssh-patator  ", "brute_force"),  # whitespace/case normalised
    ],
)
def test_cicids_label_mapping(label, expected):
    assert cicids.map_label(label) == expected


def test_cicids_attempted_dropped_by_default():
    assert cicids.map_label("DoS Hulk - Attempted") is None
    assert cicids.map_label("DoS Hulk - Attempted", attempted="benign") == "benign"


def test_cicids_unknown_label_raises():
    with pytest.raises(ValueError):
        cicids.map_label("Totally New Attack")


def test_cicids_clean_features_removes_inf_and_nan():
    values = np.array([[1.0, np.inf], [np.nan, -np.inf]], dtype=np.float32)
    cleaned = cicids.clean_features(values)
    assert np.isfinite(cleaned).all()
    assert cleaned[0, 1] == -1.0 and cleaned[1, 0] == -1.0


def test_ransap_window_features_shape_and_entropy_ratio():
    # 3 writes in second 0 (two high-entropy), 1 write in second 1 (low entropy)
    writes = pd.DataFrame(
        {
            "sec": [100, 100, 100, 101],
            "nsec": [0, 1000, 2000, 0],
            "lba": [0, 8, 16, 24],
            "size": [4096, 4096, 4096, 4096],
            "entropy": [0.95, 0.99, 0.2, 0.1],
        }
    )
    windows = ransap.window_features(writes, window_seconds=1.0)
    assert windows.shape == (2, len(ransap.FEATURES))
    # window 0: 2 of 3 writes are high-entropy
    assert windows[0, 3] == pytest.approx(2 / 3)
    # window 1: no high-entropy writes
    assert windows[1, 3] == 0.0


def test_ransap_window_features_normalises_bits_per_byte():
    writes = pd.DataFrame(
        {"sec": [0, 0], "nsec": [0, 1], "lba": [0, 8], "size": [4096, 4096], "entropy": [8.0, 7.2]}
    )
    windows = ransap.window_features(writes, window_seconds=1.0)
    # entropy of 8 bits/byte -> normalised 1.0, both are high-entropy
    assert windows[0, 2] == pytest.approx(0.95, abs=0.05)
    assert windows[0, 3] == 1.0


def test_ransap_sequences_slicing_and_idle_skip():
    windows = np.zeros((100, len(ransap.FEATURES)), dtype=np.float32)
    windows[:50, 0] = 1.0  # first 50 windows are active (non-zero write ops)
    seqs = ransap.sequences(windows, length=30, stride=15, skip_idle=True)
    assert seqs.shape[1:] == (30, len(ransap.FEATURES))
    # every kept sequence has some write activity
    assert (seqs[:, :, 0].sum(axis=1) > 0).all()
