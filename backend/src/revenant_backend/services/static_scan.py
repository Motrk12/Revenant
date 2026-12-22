"""Static scanning: the static (EMBER2024) model on executables the agent backs up.

The agent pushes every file written in a protected folder to the vault and reports it as a
``file_version`` event. When that file is a Windows executable, the server reads it back from the
vault (backend role), turns it into the EMBER v3 feature vector with ``thrember`` (the extractor the
model was trained with, 2,568 values), and classifies it with the static model. A malicious verdict
then goes to the control unit like any other detection, which quarantines the file: a reversible
response, because a static verdict says what a file *is*, not that it has done anything yet.

The file is parsed, never executed. Parsing bytes an attacker chose is still untrusted input, so it
is bounded: only paths with an executable extension and content that starts with ``MZ``, at most
``MAX_BYTES`` each, at most ``MAX_PER_BATCH`` new files per batch, each distinct SHA-256 parsed once
(its verdict is cached), and a parser error only skips that file.

``thrember`` is the ml package's optional ``[ember]`` dependency. Without it the scanner says so
once in the log and stays off; nothing else in the backend changes.
"""

import logging
from collections import OrderedDict
from pathlib import PureWindowsPath

import numpy as np

from revenant_backend.models import Event

logger = logging.getLogger(__name__)

PE_EXTENSIONS = frozenset({".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".drv", ".efi", ".com"})
MAX_BYTES = 50 * 1024 * 1024
MAX_PER_BATCH = 5
CACHE_SIZE = 4096


def _make_signify_compatible() -> None:
    """Let thrember read Authenticode-signed files with the installed signify.

    thrember 0.1.0's signature feature slices ``signed_data.certificates`` (``certs[:-1]``), which
    was a list in older signify; signify 0.8 returns a ``CertificateStore`` that can be iterated and
    counted but not indexed, so every *signed* PE (Windows' own DLLs, most installed software)
    failed extraction and went unscanned. This gives the store list-style indexing over the same
    iteration order, which is all thrember asks of it. Training never hit this: it vectorised
    EMBER2024's pre-extracted JSON, not raw files.
    """
    try:
        from signify.x509.context import CertificateStore
    except ImportError:
        return
    if not hasattr(CertificateStore, "__getitem__"):
        CertificateStore.__getitem__ = lambda self, key: list(self)[key]


def is_candidate(payload: dict) -> bool:
    """A backed-up file worth parsing: an executable's name, a hash, and a bounded size."""
    path, sha = payload.get("path"), payload.get("sha256")
    if not path or not sha:
        return False
    size = int(payload.get("size_bytes") or 0)
    return PureWindowsPath(str(path)).suffix.lower() in PE_EXTENSIONS and 0 < size <= MAX_BYTES


class StaticScanner:
    def __init__(self, extractor=None):
        self._extractor = extractor
        self._unavailable: str | None = None
        self._verdicts: OrderedDict[str, dict | None] = OrderedDict()

    def _ready(self) -> bool:
        if self._extractor is not None:
            return True
        if self._unavailable is not None:
            return False
        try:
            import thrember  # optional: pip install -e "ml[ember]"

            _make_signify_compatible()
            self._extractor = thrember.PEFeatureExtractor()
            return True
        except Exception as exc:  # ImportError, or its own dependencies missing
            self._unavailable = f"{type(exc).__name__}: {exc}"
            logger.warning("static scanning is off: thrember is unavailable (%s)",
                           self._unavailable)
            return False

    def features(self, data: bytes) -> np.ndarray | None:
        """The EMBER v3 vector for a PE file, or None when it is not one or cannot be parsed."""
        if data[:2] != b"MZ":
            return None
        try:
            return np.asarray(self._extractor.feature_vector(data), dtype=np.float32)
        except Exception as exc:  # a malformed (or deliberately hostile) PE: skip it, never fail
            logger.info("static features could not be extracted: %s", exc)
            return None

    def scan(self, host, vault, endpoint_id: int, path: str, sha256: str) -> dict | None:
        """Classify one backed-up file; None when it is not a PE or could not be read or parsed."""
        if sha256 in self._verdicts:
            self._verdicts.move_to_end(sha256)
            return self._verdicts[sha256]
        try:
            versions = vault.list_versions(endpoint_id, path)
            match = max(
                (v for v in versions if v["sha256"] == sha256), key=lambda v: v["version"],
                default=None,
            )
            result = None
            if match is not None:
                data, _ = vault.read_content(match["id"])
                vector = self.features(data)
                if vector is not None:
                    result = host.classify("static", vector)
        except Exception as exc:  # vault unreachable, or a model that takes another shape
            logger.warning("static scan of %s failed: %s", path, exc)
            return None  # not cached: a later push of the same file is tried again
        self._verdicts[sha256] = result
        while len(self._verdicts) > CACHE_SIZE:
            self._verdicts.popitem(last=False)
        return result

    def scan_batch(
        self, host, vault, endpoint_id: int, events: list[Event]
    ) -> list[tuple[Event, dict]]:
        """Every executable this batch backed up, with its static verdict."""
        if vault is None or "static" not in host.available:
            return []
        candidates = [e for e in events if e.type == "file_version" and is_candidate(e.payload)]
        if not candidates or not self._ready():
            return []
        results: list[tuple[Event, dict]] = []
        parsed = 0
        for event in candidates:
            sha = str(event.payload["sha256"])
            if sha not in self._verdicts:
                if parsed >= MAX_PER_BATCH:
                    logger.info(
                        "static scan: %s left unscanned (more than %d new executables in a batch)",
                        event.payload["path"], MAX_PER_BATCH,
                    )
                    continue
                parsed += 1
            result = self.scan(host, vault, endpoint_id, str(event.payload["path"]), sha)
            if result is not None:
                results.append((event, result))
        return results
