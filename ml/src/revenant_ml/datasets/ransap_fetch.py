"""Download RanSAP run-by-run from GitHub, cache window features, then reclaim the disk.

The write side of RanSAP is roughly 31 GB across 1495 runs, which does not fit alongside the
EMBER feature files on a 200 GB disk. So this fetcher never holds more than one raw trace at a
time:

    download ata_write.* -> compute + cache the window features -> truncate the raw file to a
    small studyable sample and drop a `.truncated` marker -> next run

``ransap.discover()`` still finds every run afterwards and ``ransap.trace_windows()`` still serves
the cached features, so training works untouched. The marker exists so that reading a truncated
trace raises ``TruncatedTrace`` instead of silently training on a fraction of each recording — a
cleared window cache must fail loudly, not produce quietly wrong metrics.

Only the **write side** is fetched (`ata_write.csv` / `ata_write.zip`). The read side is never
downloaded because the model does not use it: the Windows agent can observe writes to protected
files, not the raw read stream. See ml/DATASETS.md.

Source: https://github.com/manabu-hirano/RanSAP (CC BY-ND 4.0 — cite Hirano et al. 2022, 2019).
This downloads behavioural *storage traces*, never an executable: there is no malware in it.

Usage:
    python -m revenant_ml.datasets.ransap_fetch fetch            # all runs, resumable
    python -m revenant_ml.datasets.ransap_fetch fetch --limit 20 # just the first 20
    python -m revenant_ml.datasets.ransap_fetch status           # how far along we are
"""

import argparse
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from revenant_ml.config import DATA_DIR
from revenant_ml.datasets import ransap

RAW_BASE = "https://raw.githubusercontent.com/manabu-hirano/RanSAP/main"
LISTING = "listing.txt"
KEEP_SAMPLE_LINES = 500  # a studyable head of each trace, as we do for the EMBER archives
WINDOW_SECONDS = 1.0  # must match training.SEQ_WINDOW_SECONDS, or the cache will not be reused
_CHUNK = 1 << 20


def root_dir(root: Path | None = None) -> Path:
    return Path(root or DATA_DIR / "ransap")


def cache_dir(root: Path | None = None) -> Path:
    return root_dir(root) / ".window_cache"


def write_entries(root: Path | None = None) -> list[str]:
    """The write-side paths from listing.txt, in the order they will be fetched."""
    listing = root_dir(root) / LISTING
    if not listing.exists():
        raise FileNotFoundError(f"{listing} is missing — it lists the dataset's files")
    entries = []
    for line in listing.read_text(encoding="utf-8-sig").splitlines():
        path = line.strip().replace("\\", "/")
        if path.endswith((f"/{ransap.WRITE_CSV}", f"/{ransap.WRITE_ZIP}")):
            entries.append(path)
    return entries


def _done(destination: Path) -> bool:
    """A run is done when its raw trace has been processed and truncated."""
    return (destination.parent / ransap.TRUNCATED_MARKER).exists()


def _download(url: str, destination: Path, attempts: int = 4) -> int:
    """Fetch to a .part file then move it into place, so an interrupted run leaves no half file."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_suffix(destination.suffix + ".part")
    for attempt in range(1, attempts + 1):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "revenant-ml/0.1"})
            with urllib.request.urlopen(request, timeout=120) as response, partial.open("wb") as f:
                while chunk := response.read(_CHUNK):
                    f.write(chunk)
            partial.replace(destination)
            return destination.stat().st_size
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            partial.unlink(missing_ok=True)
            if attempt == attempts:
                raise
            delay = 2**attempt
            print(f"    retry {attempt}/{attempts - 1} in {delay}s ({exc})", flush=True)
            time.sleep(delay)
    raise AssertionError("unreachable")


def _truncate(source: Path, keep_lines: int = KEEP_SAMPLE_LINES) -> int:
    """Replace a processed trace with its first lines, then mark the run as truncated."""
    if source.suffix == ".zip":
        # Keep zipped traces whole: they are already compressed, and rebuilding the archive to
        # save a few MB is not worth the chance of writing a corrupt one.
        (source.parent / ransap.TRUNCATED_MARKER).write_text(
            "zip kept whole; window features are cached\n", encoding="utf-8"
        )
        return source.stat().st_size
    head: list[bytes] = []
    with source.open("rb") as handle:
        for _ in range(keep_lines):
            line = handle.readline()
            if not line:
                break
            head.append(line)
    source.write_bytes(b"".join(head))
    (source.parent / ransap.TRUNCATED_MARKER).write_text(
        f"first {len(head)} lines kept for study; the full trace is in the window cache\n",
        encoding="utf-8",
    )
    return source.stat().st_size


def _trace_for(run_dir: Path, root: Path) -> ransap.Trace | None:
    """Build the one Trace for a run directory, reusing discover()'s parsing rules."""
    for trace in ransap.discover(root):
        if trace.path == run_dir:
            return trace
    return None


def fetch(root: Path | None = None, limit: int | None = None, only: str | None = None) -> dict:
    """Download, cache and truncate each run in turn. Safe to interrupt and re-run."""
    base = root_dir(root)
    entries = write_entries(root)
    if only:
        entries = [e for e in entries if only in e]
        if not entries:
            print(f"nothing in listing.txt matches {only!r}", flush=True)
            return {"fetched": 0, "skipped": 0, "failed": 0}

    fetched = skipped = failed = 0
    downloaded_bytes = kept_bytes = 0
    considered = entries[:limit] if limit else entries
    total = len(considered)
    print(f"RanSAP write side: {total} runs to process under {base}", flush=True)

    for index, relative in enumerate(considered, 1):
        destination = base / relative
        label = "/".join(relative.split("/")[-3:-1])
        if _done(destination):
            skipped += 1
            continue
        try:
            size = _download(f"{RAW_BASE}/{relative}", destination)
            downloaded_bytes += size

            trace = _trace_for(destination.parent, base)
            if trace is None:  # a directory name listing.txt has but _RUN_RE will not parse
                print(f"[{index}/{total}] {label}: unparseable run name, left as-is", flush=True)
                skipped += 1
                continue

            windows = ransap.trace_windows(trace, WINDOW_SECONDS, cache_dir(root))
            kept = _truncate(destination)
            kept_bytes += kept
            fetched += 1
            print(
                f"[{index}/{total}] {label}  {size / 1e6:7.1f} MB -> "
                f"{len(windows):5d} windows, kept {kept / 1e6:5.2f} MB",
                flush=True,
            )
        except Exception as exc:  # keep going: one bad run must not end a multi-hour fetch
            failed += 1
            destination.with_suffix(destination.suffix + ".part").unlink(missing_ok=True)
            print(f"[{index}/{total}] {label}: FAILED {type(exc).__name__}: {exc}", flush=True)

    print(
        f"\ndone: {fetched} fetched, {skipped} already done, {failed} failed. "
        f"Downloaded {downloaded_bytes / 1e9:.2f} GB, kept {kept_bytes / 1e9:.2f} GB on disk.",
        flush=True,
    )
    return {"fetched": fetched, "skipped": skipped, "failed": failed}


def status(root: Path | None = None) -> dict:
    base = root_dir(root)
    entries = write_entries(root)
    done = sum(1 for e in entries if _done(base / e))
    cached = len(list(cache_dir(root).glob("*.npy"))) if cache_dir(root).exists() else 0
    report = {"runs": len(entries), "done": done, "remaining": len(entries) - done,
              "cached_window_files": cached}
    print(f"runs in listing      : {report['runs']}")
    print(f"processed (truncated): {report['done']}")
    print(f"remaining            : {report['remaining']}")
    print(f"cached window files  : {report['cached_window_files']}")
    if report["remaining"] == 0 and report["runs"]:
        print("\nready: python -m revenant_ml.train --models behaviour")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("command", choices=["fetch", "status"])
    parser.add_argument("--data-root", type=Path, default=None)
    parser.add_argument("--limit", type=int, default=None, help="process only the first N runs")
    parser.add_argument("--only", default=None, help="substring filter on the listing path")
    args = parser.parse_args(argv)

    if args.command == "status":
        status(args.data_root)
        return 0
    result = fetch(args.data_root, limit=args.limit, only=args.only)
    return 1 if result["failed"] and not result["fetched"] else 0


if __name__ == "__main__":
    sys.exit(main())
