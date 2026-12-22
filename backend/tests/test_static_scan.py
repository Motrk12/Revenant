"""Live static scanning of executables the agent backs up, and the response it triggers."""

import hashlib
import os
from pathlib import Path

import pytest
from sqlalchemy import select

from revenant_backend.models import Action, Command, Detection, Incident
from revenant_backend.services import static_scan
from revenant_backend.services.static_scan import StaticScanner, is_candidate


class FakeHost:
    """Every sample gets one fixed verdict and score (like the conftest host)."""

    def __init__(self, verdict: str = "malware", score: float = 0.97):
        self._verdict, self._score = verdict, score

    @property
    def available(self) -> list[str]:
        return ["static", "network", "behaviour"]

    def classify(self, kind: str, values) -> dict:
        return {"model_kind": kind, "verdict": self._verdict, "score": self._score,
                "confidence": self._score, "technique": None}


PE = b"MZ" + b"\x90" * 4000
TOOL = "C:\\Users\\Me\\Downloads\\tool.exe"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _version(path: str, data: bytes) -> dict:
    """A file_version event payload, as the agent reports a vault push."""
    return {"path": path, "sha256": _sha(data), "size_bytes": len(data)}


class FakeExtractor:
    def __init__(self, fail: bool = False):
        self.calls = 0
        self.fail = fail

    def feature_vector(self, data: bytes):
        self.calls += 1
        if self.fail:
            raise ValueError("not a valid PE")
        return [0.0] * 2568


class FakeVault:
    """The two backend-role reads the scanner uses, over an in-memory set of files."""

    def __init__(self, files: dict[str, bytes]):
        self.files = files
        self.reads = 0

    def list_versions(self, endpoint_id, path):
        data = self.files.get(path)
        return [] if data is None else [{"id": 1, "version": 1, "sha256": _sha(data), "path": path}]

    def read_content(self, version_id):
        self.reads += 1
        data = next(iter(self.files.values()))
        return data, _sha(data)


class Ev:
    def __init__(self, path, data, type_="file_version"):
        self.id = 1
        self.type = type_
        self.payload = {"path": path, "sha256": _sha(data), "size_bytes": len(data)}


def test_a_certificate_store_can_be_sliced_the_way_thrember_does():
    context = pytest.importorskip("signify.x509.context")
    static_scan._make_signify_compatible()

    store = context.CertificateStore(["leaf", "intermediate", "root"])

    assert store[:-1] == ["leaf", "intermediate"]
    assert store[0] == "leaf"


def test_a_real_signed_windows_dll_is_featurised():
    # Authenticode-signed files (all of Windows, most installed software) used to fail extraction.
    pytest.importorskip("thrember")
    dll = Path(os.environ.get("SystemRoot", "C:\\Windows")) / "System32" / "kernel32.dll"
    if not dll.exists():
        pytest.skip("needs a Windows system DLL")
    scanner = StaticScanner()
    assert scanner._ready()
    vector = scanner.features(dll.read_bytes())
    assert vector is not None and vector.shape == (2568,)


def test_only_bounded_executables_are_candidates():
    assert is_candidate({"path": TOOL, "sha256": "ab", "size_bytes": 10})
    assert is_candidate({"path": "C:\\x\\LIB.DLL", "sha256": "ab", "size_bytes": 10})
    assert not is_candidate({"path": "C:\\x\\notes.txt", "sha256": "ab", "size_bytes": 10})
    assert not is_candidate({"path": TOOL, "sha256": "ab", "size_bytes": static_scan.MAX_BYTES + 1})
    assert not is_candidate({"path": TOOL, "size_bytes": 10})


def test_an_executable_is_classified_once_per_hash():
    extractor, vault = FakeExtractor(), FakeVault({TOOL: PE})
    scanner = StaticScanner(extractor=extractor)
    host = FakeHost("malware", 0.97)

    first = scanner.scan_batch(host, vault, 1, [Ev(TOOL, PE)])
    again = scanner.scan_batch(host, vault, 1, [Ev(TOOL, PE)])

    assert [r["verdict"] for _, r in first] == ["malware"]
    assert [r["model_kind"] for _, r in again] == ["static"]
    assert extractor.calls == 1 and vault.reads == 1  # the second batch used the cached verdict


def test_files_that_are_not_pe_or_do_not_parse_are_skipped():
    host = FakeHost("malware", 0.97)
    text = b"just text renamed to .exe"
    not_pe = StaticScanner(FakeExtractor())
    unparsable = StaticScanner(FakeExtractor(fail=True))
    assert not_pe.scan_batch(host, FakeVault({TOOL: text}), 1, [Ev(TOOL, text)]) == []
    assert unparsable.scan_batch(host, FakeVault({TOOL: PE}), 1, [Ev(TOOL, PE)]) == []


def test_nothing_is_scanned_without_a_vault_or_a_static_model():
    scanner = StaticScanner(extractor=FakeExtractor())

    class NoStatic(FakeHost):
        @property
        def available(self):
            return ["behaviour"]

    assert scanner.scan_batch(FakeHost(), None, 1, [Ev(TOOL, PE)]) == []
    assert scanner.scan_batch(NoStatic(), FakeVault({TOOL: PE}), 1, [Ev(TOOL, PE)]) == []


def test_a_batch_parses_at_most_a_few_new_executables(monkeypatch):
    monkeypatch.setattr(static_scan, "MAX_PER_BATCH", 2)
    extractor = FakeExtractor()
    files = {f"C:\\x\\{i}.dll": PE + bytes([i]) for i in range(5)}
    events = [Ev(path, data) for path, data in files.items()]

    class Vault(FakeVault):
        def read_content(self, version_id):
            return PE, ""

    StaticScanner(extractor).scan_batch(FakeHost(), Vault(files), 1, events)
    assert extractor.calls == 2


def test_a_malicious_executable_is_quarantined_not_deleted(app, client, session, agent_headers):
    app.state.inference_host = FakeHost("malware", 0.97)
    app.state.vault = FakeVault({TOOL: PE})
    app.state.static_scanner = StaticScanner(extractor=FakeExtractor())

    report = "C:\\Users\\Me\\Documents\\report.docx"
    batch = {"hostname": "PC-01", "features": [], "events": [
        {"type": "file_version", "payload": _version(TOOL, PE)},
        {"type": "file", "payload": {"path": report, "kind": "Modified"}},
    ]}
    response = client.post("/api/v1/events", headers=agent_headers, json=batch)

    assert response.status_code == 200
    detection = session.scalars(select(Detection)).one()
    assert (detection.model_kind, detection.verdict) == ("static", "malware")
    incident = session.scalars(select(Incident)).one()
    actions = session.scalars(select(Action).where(Action.incident_id == incident.id)).all()
    assert [(a.kind, a.target) for a in actions] == [("quarantine", TOOL)]  # no delete, no recovery
    assert [c.kind for c in session.scalars(select(Command))] == ["quarantine"]


def test_a_benign_executable_is_recorded_and_left_alone(app, client, session, agent_headers):
    app.state.inference_host = FakeHost("benign", 0.02)
    app.state.vault = FakeVault({TOOL: PE})
    app.state.static_scanner = StaticScanner(extractor=FakeExtractor())

    batch = {"hostname": "PC-01", "features": [],
             "events": [{"type": "file_version", "payload": _version(TOOL, PE)}]}
    client.post("/api/v1/events", headers=agent_headers, json=batch)

    assert session.scalars(select(Detection)).one().verdict == "benign"
    assert session.scalars(select(Incident)).all() == []
