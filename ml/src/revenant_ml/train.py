"""``python -m revenant_ml.train`` — train and export the ONNX models.

  python -m revenant_ml.train --smoke              # synthetic, no downloads (pipeline check)
  python -m revenant_ml.train                       # all three on the real datasets
  python -m revenant_ml.train --models network      # just one
"""

import argparse
import sys
import time
from pathlib import Path

from revenant_ml.config import ARTIFACTS_DIR, MODEL_KINDS
from revenant_ml.training import prepare, train_and_export


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Train Revenant models and export to ONNX")
    parser.add_argument("--models", nargs="+", choices=MODEL_KINDS, default=list(MODEL_KINDS))
    parser.add_argument("--smoke", action="store_true", help="synthetic data, no downloads")
    parser.add_argument("--data-root", type=Path, default=None)
    parser.add_argument("--artifacts-dir", type=Path, default=ARTIFACTS_DIR)
    args = parser.parse_args(argv)

    failures = []
    for kind in args.models:
        print(f"\n=== {kind} {'(smoke)' if args.smoke else ''} ===")
        started = time.perf_counter()
        try:
            prepared = prepare(kind, args.data_root, smoke=args.smoke)
            directory = train_and_export(prepared, args.artifacts_dir)
        except FileNotFoundError as exc:
            print(f"  SKIPPED: {exc}")
            failures.append(kind)
            continue
        elapsed = time.perf_counter() - started
        print(f"  wrote {directory} in {elapsed:.1f}s "
              f"(train={len(prepared.y_train)}, test={len(prepared.y_test)})")

    if failures and not args.smoke:
        missing = ", ".join(failures)
        print(f"\nMissing datasets for: {missing} — see ml/DATASETS.md", file=sys.stderr)
    trained = [k for k in args.models if k not in failures]
    return 0 if trained else 1


if __name__ == "__main__":
    sys.exit(main())
