"""Regenerate the end-to-end scenario's behavioural fixture from real RanSAP data.

The scenario needs one sequence the behaviour model confidently calls ransomware. A feature vector
only means something to the model trained on its scales, so when the behaviour model is retrained
this fixture must be regenerated — otherwise `make e2e` fails with a confident *benign* verdict and
looks like a broken pipeline rather than a stale fixture. That is exactly what happened when the
model moved from synthetic smoke data to real RanSAP.

    python ml/make_behaviour_fixture.py            # search and write the fixture
    python ml/make_behaviour_fixture.py --check     # verify the committed one still scores high

Nothing here is malware: these are recorded storage-access features (write ops, bytes, entropy),
never an executable.
"""

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
FIXTURE = REPO / "sim" / "fixtures" / "behaviour_ransomware_ransap.json"
ARTIFACTS = REPO / "ml" / "artifacts"
MIN_SCORE = 0.90  # a fixture the model is lukewarm about would make the scenario flaky


def _classifier():
    from revenant_ml.inference import Classifier

    return Classifier(ARTIFACTS)


def check() -> int:
    """Score the committed fixture against the current model."""
    if not FIXTURE.exists():
        print(f"missing: {FIXTURE}", file=sys.stderr)
        return 2
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    values = np.asarray(payload["values"], dtype=np.float32)
    result = _classifier().classify(values, "behaviour")
    ok = result["verdict"] == "ransomware" and result["score"] >= MIN_SCORE
    print(f"fixture: {payload['provenance']['run']} ({payload['provenance']['family']})")
    print(f"current model: verdict={result['verdict']} score={result['score']:.6f}")
    print("OK" if ok else f"STALE — regenerate: python {Path(__file__).name}")
    return 0 if ok else 1


def generate(limit: int = 150) -> int:
    from revenant_ml.datasets import ransap, ransap_fetch

    cache = ransap_fetch.cache_dir()
    classifier = _classifier()
    traces = [t for t in ransap.discover() if t.label == 1]
    if not traces:
        print("no ransomware traces found — run the RanSAP fetch first", file=sys.stderr)
        return 2

    best = None
    scanned = 0
    for trace in traces:
        windows = ransap.trace_windows(trace, 1.0, cache)
        seqs = ransap.sequences(windows, 30, 15)
        if not len(seqs):
            continue
        scanned += 1
        for index, seq in enumerate(seqs[:4]):
            result = classifier.classify(seq.astype(np.float32), "behaviour")
            if result["verdict"] != "ransomware":
                continue
            if best is None or result["score"] > best[0]:
                best = (result["score"], trace, index, seq)
        if scanned >= limit:
            break

    if best is None:
        print(f"no sequence in {scanned} traces was classified as ransomware", file=sys.stderr)
        return 1

    score, trace, index, seq = best
    payload = {
        "description": (
            "A real ransomware-positive behavioural sequence for the end-to-end scenario."
        ),
        "provenance": {
            "dataset": "RanSAP (Hirano et al.), write-side storage access traces",
            "config": trace.config,
            "program": trace.program,
            "family": trace.family,
            "run": trace.path.name,
            "recorded_at": trace.recorded_at.isoformat(),
            "sequence_index": index,
        },
        "shape": {
            "windows": int(seq.shape[0]),
            "features": int(seq.shape[1]),
            "window_seconds": 1.0,
            "feature_names": list(ransap.FEATURES),
        },
        "scored": {
            "model": "behaviour (RanSAP-trained)",
            "verdict": "ransomware",
            "threat_score": round(float(score), 6),
            "scored_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "note": (
            "These are real recorded storage-access features, not synthetic numbers and not "
            "malware. Regenerate with ml/make_behaviour_fixture.py if the model is retrained."
        ),
        "values": [[round(float(v), 6) for v in row] for row in seq],
    }
    FIXTURE.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {FIXTURE.relative_to(REPO)}")
    print(f"  {trace.family} / {trace.path.name}  score {score:.6f}  (searched {scanned} traces)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="verify the committed fixture")
    parser.add_argument("--limit", type=int, default=150, help="how many traces to search")
    args = parser.parse_args(argv)
    return check() if args.check else generate(args.limit)


if __name__ == "__main__":
    raise SystemExit(main())
