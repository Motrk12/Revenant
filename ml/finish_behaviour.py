r"""Wait for the RanSAP fetch to finish, then train and evaluate the behaviour model.

Run detached so the pipeline completes without supervision:

    Start-Process .venv\Scripts\python.exe `
        -ArgumentList 'ml\finish_behaviour.py' -WindowStyle Hidden

It refuses to train on a partial dataset. The behaviour split holds out the *latest* recording of
each program, so a missing run silently changes which recordings land in train, validation and test
— the metrics would look fine and mean something different from what the report claims. If the
fetch stalls, this stops and says so instead of producing a number.
"""

import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LOG = REPO / "ml" / "data" / "finish_behaviour.log"
PYTHON = sys.executable

POLL_SECONDS = 120
# How long to keep waiting when the count stops moving. The fetch retries transient failures itself,
# so a count that has not moved in this long means it is not coming back on its own.
STALL_LIMIT_SECONDS = 1800


def log(message: str) -> None:
    line = f"{datetime.now(UTC):%Y-%m-%d %H:%M:%S} {message}"
    print(line, flush=True)
    with LOG.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def run(args: list[str], label: str) -> bool:
    log(f"--- {label}: {' '.join(args)}")
    completed = subprocess.run(args, cwd=REPO, capture_output=True, text=True)
    for stream in (completed.stdout, completed.stderr):
        for raw in (stream or "").splitlines():
            if raw.strip():
                log(f"    {raw.rstrip()}")
    ok = completed.returncode == 0
    log(f"--- {label}: {'ok' if ok else f'FAILED (exit {completed.returncode})'}")
    return ok


def remaining() -> int:
    from revenant_ml.datasets import ransap_fetch

    entries = ransap_fetch.write_entries()
    base = ransap_fetch.root_dir()
    done = sum(1 for e in entries if (base / e).parent.joinpath(".truncated").exists())
    return len(entries) - done


def main() -> int:
    log("waiting for the RanSAP fetch to finish")
    last_remaining = remaining()
    last_change = time.monotonic()

    while True:
        left = remaining()
        if left == 0:
            log("fetch complete: every run processed")
            break
        if left != last_remaining:
            log(f"{left} runs remaining")
            last_remaining = left
            last_change = time.monotonic()
        elif time.monotonic() - last_change > STALL_LIMIT_SECONDS:
            log(
                f"STOPPING: {left} runs still missing and the count has not moved for "
                f"{STALL_LIMIT_SECONDS // 60} minutes. Re-run "
                f"`python -m revenant_ml.datasets.ransap_fetch fetch` — it is resumable. "
                f"Not training: a partial dataset changes which recordings are held out, so the "
                f"metrics would be wrong rather than merely incomplete."
            )
            return 2
        time.sleep(POLL_SECONDS)

    if not run([PYTHON, "-m", "revenant_ml.train", "--models", "behaviour"], "train behaviour"):
        return 1
    if not run([PYTHON, "-m", "revenant_ml.evaluate"], "evaluate all models"):
        return 1

    log("done: behaviour trained and all three models evaluated -> ml/reports/metrics.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
