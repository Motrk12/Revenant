import numpy as np
import pandas as pd
import pytest

from revenant_ml.datasets import cicids, ransap, ransap_fetch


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


# The real header of the corrected CIC-IDS2017 day CSVs (91 columns).
CICIDS_HEADER = (
    "id,Flow ID,Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Flow Duration,Total Fwd Packet,"
    "Total Bwd packets,Total Length of Fwd Packet,Total Length of Bwd Packet,Fwd Packet Length Max,"
    "Fwd Packet Length Min,Fwd Packet Length Mean,Fwd Packet Length Std,Bwd Packet Length Max,"
    "Bwd Packet Length Min,Bwd Packet Length Mean,Bwd Packet Length Std,Flow Bytes/s,"
    "Flow Packets/s,Flow IAT Mean,Flow IAT Std,Flow IAT Max,Flow IAT Min,Fwd IAT Total,"
    "Fwd IAT Mean,Fwd IAT Std,Fwd IAT Max,Fwd IAT Min,Bwd IAT Total,Bwd IAT Mean,Bwd IAT Std,"
    "Bwd IAT Max,Bwd IAT Min,Fwd PSH Flags,Bwd PSH Flags,Fwd URG Flags,Bwd URG Flags,"
    "Fwd RST Flags,Bwd RST Flags,Fwd Header Length,Bwd Header Length,Fwd Packets/s,"
    "Bwd Packets/s,Packet Length Min,Packet Length Max,Packet Length Mean,Packet Length Std,"
    "Packet Length Variance,FIN Flag Count,SYN Flag Count,RST Flag Count,PSH Flag Count,"
    "ACK Flag Count,URG Flag Count,CWR Flag Count,ECE Flag Count,Down/Up Ratio,"
    "Average Packet Size,Fwd Segment Size Avg,Bwd Segment Size Avg,Fwd Bytes/Bulk Avg,"
    "Fwd Packet/Bulk Avg,Fwd Bulk Rate Avg,Bwd Bytes/Bulk Avg,Bwd Packet/Bulk Avg,"
    "Bwd Bulk Rate Avg,Subflow Fwd Packets,Subflow Fwd Bytes,Subflow Bwd Packets,"
    "Subflow Bwd Bytes,FWD Init Win Bytes,Bwd Init Win Bytes,Fwd Act Data Pkts,"
    "Fwd Seg Size Min,Active Mean,Active Std,Active Max,Active Min,Idle Mean,Idle Std,Idle Max,"
    "Idle Min,ICMP Code,ICMP Type,Total TCP Flow Time,Label,Attempted Category"
)


def _cicids_row(i, timestamp, label, attempted=-1, flow_bytes="1.0"):
    # id, Flow ID, Src IP, Src Port, Dst IP, Dst Port, Protocol, Timestamp
    leading = [str(i), f"f{i}", "10.0.0.1", "1234", "10.0.0.2", "80", "6", timestamp]
    middle = ["1"] * 81  # Flow Duration .. Total TCP Flow Time
    middle[CICIDS_HEADER.split(",").index("Flow Bytes/s") - len(leading)] = flow_bytes
    return ",".join(leading + middle + [label, str(attempted)])


def test_cicids_load_reads_real_layout(tmp_path):
    assert len(CICIDS_HEADER.split(",")) == 91
    rows = [
        _cicids_row(1, "2017-07-04 09:00:00.0", "BENIGN"),
        _cicids_row(2, "2017-07-04 09:00:01.0", "PortScan", flow_bytes="inf"),
        _cicids_row(3, "2017-07-04 09:00:02.0", "DoS Hulk - Attempted", attempted=1),
    ]
    (tmp_path / "tuesday.csv").write_text(CICIDS_HEADER + "\n" + "\n".join(rows) + "\n")

    features, classes, timestamps = cicids.load(tmp_path)

    assert list(classes) == ["benign", "portscan"]  # the Attempted flow is dropped
    assert features.shape == (2, 83)  # 91 columns minus the 8 identifier/label columns
    assert "Dst Port" in features.columns and "Src IP" not in features.columns
    assert features.dtypes.unique().tolist() == [np.float32]
    assert np.isinf(features["Flow Bytes/s"].to_numpy()).any()  # cleaned later by clean_features
    assert timestamps.notna().all()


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


# --------------------------------------------------------------------------- EMBER2024
import json  # noqa: E402
import zipfile  # noqa: E402

from revenant_ml.datasets import ember  # noqa: E402


class _StubExtractor:
    """Stands in for thrember.PEFeatureExtractor: a 4-value vector derived from the record."""

    def process_raw_features(self, record):
        return [record["n"], 1.0, 2.0, 3.0]


def _ember_zip(path, records):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("week1.jsonl", "\n".join(json.dumps(r) for r in records) + "\n")


@pytest.mark.parametrize(
    "record,expected",
    [
        ({"label": 0, "behavior": []}, 0),
        ({"label": 1, "behavior": ["downloader"]}, 1),
        ({"label": 1, "behavior": ["ransomware", "worm"]}, 2),
        ({"label": None}, ember.UNLABELED),
    ],
)
def test_ember_label_record(record, expected):
    assert ember.label_record(record) == expected


def test_ember_archive_keeps_every_ransomware_row(tmp_path):
    records = [
        {"n": i, "label": 1 if i % 10 == 0 else 0,
         "behavior": ["ransomware"] if i % 10 == 0 else [],
         "first_submission_date": f"2024-01-{i % 28 + 1:02d}"}
        for i in range(200)
    ]
    _ember_zip(tmp_path / "Win64_train.zip", records)
    out = ember.vectorize_archive(
        tmp_path / "Win64_train.zip", "train", sample_rate=0.0, keep_all_ransomware=True,
        extractor=_StubExtractor(),
    )
    with np.load(out) as chunk:
        assert out == ember.chunk_path(tmp_path, "Win64_train.zip")
        assert set(chunk["y"].tolist()) == {2}  # rate 0 keeps only the ransomware rows
        assert len(chunk["y"]) == 20
        assert int(chunk["rows_seen"]) == 200
        assert chunk["X"].shape == (20, 4)


def test_ember_status_and_combine(tmp_path):
    rec = [{"n": 1, "label": 0, "behavior": [], "first_submission_date": "2024-02-01"},
           {"n": 2, "label": 1, "behavior": [], "first_submission_date": "2024-01-01"}]
    for archive in ember.archive_names("test"):
        _ember_zip(tmp_path / archive, rec)
        ember.vectorize_archive(tmp_path / archive, "test", 1.0, False, extractor=_StubExtractor())

    rows = {r["archive"]: r for r in ember.status(tmp_path)}
    assert all(rows[a]["safe_to_delete_zip"] for a in ember.archive_names("test"))
    assert not any(rows[a]["chunk_done"] for a in ember.archive_names("train"))

    ember.combine(tmp_path, "test")
    X, y, dates = ember.load(tmp_path, "test")
    assert X.shape == (6, 4) and list(y[:3]) == [1, 1, 1]  # load() sorts by submission date
    assert list(dates) == sorted(dates)
    # nothing was deleted
    assert all((tmp_path / a).exists() for a in ember.archive_names("test"))


def test_ember_delete_archive_keeps_sample_and_refuses_without_chunk(tmp_path):
    records = [{"n": i, "label": 0, "behavior": [], "first_submission_date": "2024-01-01"}
               for i in range(20)]
    zip_path = tmp_path / "Win64_test.zip"
    _ember_zip(zip_path, records)

    with pytest.raises(FileNotFoundError):  # no chunk yet -> never delete
        ember.delete_archive(zip_path)
    assert zip_path.exists()

    ember.vectorize_archive(zip_path, "test", 1.0, False, extractor=_StubExtractor())
    sample = ember.delete_archive(zip_path, keep_sample_lines=5)

    assert not zip_path.exists()
    assert sample.read_text(encoding="utf-8").count("\n") == 5
    assert ember.chunk_path(tmp_path, "Win64_test.zip").exists()


def _ransap_run(root, config, program, ts, rows, zipped):
    run_dir = root / "dataset" / config / program / f"{program}-{ts}"
    run_dir.mkdir(parents=True)
    # Real write traces have 6 columns: sec, nsec, lba, size, entropy1, entropy2 (no header).
    csv_text = "\n".join(f"{s},{ns},{lba},4096,{ent},0.0" for s, ns, lba, ent in rows) + "\n"
    if zipped:
        with zipfile.ZipFile(run_dir / ransap.WRITE_ZIP, "w") as z:
            z.writestr("ata_write.csv", csv_text)
    else:
        (run_dir / ransap.WRITE_CSV).write_text(csv_text)
    return run_dir


def test_ransap_discovers_csv_and_zip_runs(tmp_path):
    rows = [(100, 0, 0, 0.95), (100, 1000, 8, 0.99), (101, 0, 16, 0.1)]
    make = lambda cfg, prog, ts, z: _ransap_run(tmp_path, cfg, prog, ts, rows, z)  # noqa: E731
    make("original/win7-120gb-hdd", "WannaCry", "20200422_15-26-42", False)
    make("extra/win2008r2-250gb-ssd", "Darkside", "20210714_19-15-11", True)
    make("original/win7-120gb-hdd", "Excel", "20210701_23-35-36", True)

    traces = ransap.discover(tmp_path)
    assert len(traces) == 3
    by_family = {t.family: t for t in traces}
    assert by_family["WannaCry"].label == 1 and by_family["Excel"].label == 0
    # the zipped ransomware run is read transparently
    darkside = by_family["Darkside"]
    writes = ransap.read_writes(darkside.path)
    assert list(writes["size"]) == [4096, 4096, 4096]
    windows = ransap.window_features(writes, window_seconds=1.0)
    assert windows.shape == (2, len(ransap.FEATURES))


# --------------------------------------------------------------------------- ransap_fetch
def test_ransap_fetch_lists_only_write_side_entries(tmp_path):
    """The read side is never downloaded: the model only uses writes the agent can also see."""
    (tmp_path / "ransap").mkdir()
    (tmp_path / "ransap" / ransap_fetch.LISTING).write_text(
        "\ufeffdataset/original/win7-120gb-hdd/WannaCry/WannaCry-20200422_15-26-42/ata_read.csv\n"
        "dataset/original/win7-120gb-hdd/WannaCry/WannaCry-20200422_15-26-42/ata_write.csv\n"
        "dataset/extra/win7-250gb-ssd/Darkside/Darkside-20210714_19-15-11/ata_write.zip\n"
        "dataset/extra/win7-250gb-ssd/Darkside/Darkside-20210714_19-15-11/ata_read.zip\n"
        "README.md\n",
        encoding="utf-8",
    )
    entries = ransap_fetch.write_entries(tmp_path / "ransap")
    assert entries == [
        "dataset/original/win7-120gb-hdd/WannaCry/WannaCry-20200422_15-26-42/ata_write.csv",
        "dataset/extra/win7-250gb-ssd/Darkside/Darkside-20210714_19-15-11/ata_write.zip",
    ]


def test_ransap_truncation_keeps_the_run_discoverable_and_cached(tmp_path):
    """After truncation: discover() still sees the run and the cache still serves its windows."""
    rows = [(100 + i // 4, i * 1000, i * 8, 0.95) for i in range(40)]
    run_dir = _ransap_run(tmp_path, "original/win7-120gb-hdd", "WannaCry", "20200422_15-26-42",
                          rows, False)
    trace = ransap.discover(tmp_path)[0]
    cache = tmp_path / ".window_cache"
    windows = ransap.trace_windows(trace, 1.0, cache)
    assert len(windows)

    kept = ransap_fetch._truncate(run_dir / ransap.WRITE_CSV, keep_lines=5)
    assert kept < len(",".join(str(r) for r in rows))          # the file really did shrink
    assert (run_dir / ransap.TRUNCATED_MARKER).exists()

    assert len(ransap.discover(tmp_path)) == 1                 # still enumerated
    assert ransap.trace_windows(trace, 1.0, cache).shape == windows.shape  # served from cache


def test_reading_a_truncated_trace_without_a_cache_raises(tmp_path):
    """The guard that stops a cleared cache from silently training on 500 lines per run."""
    rows = [(100 + i // 4, i * 1000, i * 8, 0.95) for i in range(40)]
    run_dir = _ransap_run(tmp_path, "original/win7-120gb-hdd", "WannaCry", "20200422_15-26-42",
                          rows, False)
    ransap_fetch._truncate(run_dir / ransap.WRITE_CSV, keep_lines=5)

    trace = ransap.discover(tmp_path)[0]
    with pytest.raises(ransap.TruncatedTrace, match="only a sample"):
        ransap.read_writes(trace.path)
    # and going through trace_windows with no cache surfaces the same failure, not bad data
    with pytest.raises(ransap.TruncatedTrace):
        ransap.trace_windows(trace, 1.0, tmp_path / "empty_cache")


def test_ransap_fetch_status_counts_processed_runs(tmp_path):
    root = tmp_path / "ransap"
    root.mkdir()
    (root / ransap_fetch.LISTING).write_text(
        "dataset/original/win7-120gb-hdd/WannaCry/WannaCry-20200422_15-26-42/ata_write.csv\n"
        "dataset/original/win7-120gb-hdd/Excel/Excel-20210701_23-35-36/ata_write.csv\n",
        encoding="utf-8",
    )
    assert ransap_fetch.status(root) == {
        "runs": 2, "done": 0, "remaining": 2, "cached_window_files": 0}

    done = root / "dataset/original/win7-120gb-hdd/WannaCry/WannaCry-20200422_15-26-42"
    done.mkdir(parents=True)
    (done / ransap.TRUNCATED_MARKER).write_text("done\n", encoding="utf-8")
    assert ransap_fetch.status(root)["done"] == 1


def test_ransap_truncating_a_zip_leaves_a_csv_sample_and_reclaims_the_space(tmp_path):
    """Zips average ~27 MB; keeping 636 of them whole would defeat fetching run-by-run."""
    rows = [(100 + i // 4, i * 1000, i * 8, 0.95) for i in range(400)]
    run_dir = _ransap_run(tmp_path, "extra/win7-250gb-ssd", "Ryuk", "20201216_20-18-25", rows, True)
    zip_path = run_dir / ransap.WRITE_ZIP
    before = zip_path.stat().st_size

    trace = ransap.discover(tmp_path)[0]
    cache = tmp_path / ".window_cache"
    windows = ransap.trace_windows(trace, 1.0, cache)

    kept = ransap_fetch._truncate(zip_path, keep_lines=5)
    assert not zip_path.exists()                                  # the archive is gone
    assert (run_dir / ransap.WRITE_CSV).exists()                  # a plain sample replaces it
    assert kept < before
    assert (run_dir / ransap.TRUNCATED_MARKER).exists()

    # Still discoverable, still served from cache, still guarded.
    assert len(ransap.discover(tmp_path)) == 1
    assert ransap.trace_windows(trace, 1.0, cache).shape == windows.shape
    with pytest.raises(ransap.TruncatedTrace):
        ransap.read_writes(run_dir)


def test_ransap_shrink_reclaims_runs_left_whole_and_skips_in_flight_downloads(tmp_path):
    """Repairs runs an older fetcher marked done while keeping their full trace."""
    rows = [(100 + i // 4, i * 1000, i * 8, 0.95) for i in range(400)]
    done = _ransap_run(tmp_path, "extra/win7-250gb-ssd", "Ryuk", "20201216_20-18-25", rows, True)
    (done / ransap.TRUNCATED_MARKER).write_text("kept whole by an older fetcher\n",
                                                encoding="utf-8")

    in_flight = _ransap_run(tmp_path, "extra/win7-250gb-ssd", "Conti", "20210101_10-00-00",
                            rows, False)
    (in_flight / ransap.TRUNCATED_MARKER).write_text("done\n", encoding="utf-8")
    (in_flight / "ata_write.csv.part").write_bytes(b"partial download in progress")
    before_in_flight = (in_flight / ransap.WRITE_CSV).stat().st_size

    result = ransap_fetch.shrink(tmp_path)

    assert result["shrunk"] == 1 and result["reclaimed_bytes"] > 0
    assert not (done / ransap.WRITE_ZIP).exists()                 # reclaimed
    assert (done / ransap.WRITE_CSV).exists()
    # the run with a download in flight was left completely alone
    assert (in_flight / ransap.WRITE_CSV).stat().st_size == before_in_flight
