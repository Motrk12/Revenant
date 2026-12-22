"""The real .NET agent against real file activity on this Windows PC.

The agent runs in its dry-run mode: every sensor, upload, signature check and decision is real, but a
command is logged instead of executed, so nothing on this PC can be stopped, moved or deleted by a
wrong verdict. "Attack" is a harmless simulator in the pattern of sim/windows/simulate-encrypt.ps1
(same-size random bytes + rename, about 8 files a second) behind the project's own guard: SANDBOX=1 and
a disposable folder. Unlike that script it retries a rename that another program's open handle blocks,
and counts how often that happens. Benign workloads write the same folder.

Measured per run: the model's score over time, whether and when the server decided to respond and on
whose evidence (the behavior model or the encryption rule), how many files were already encrypted by
then, which commands were issued, whether recovery chose the version from before the run, and whether
the process named is the one that really did the writing.

  .venv\\Scripts\\python.exe exp_agent.py <agent build folder> <empty work folder>
"""

import gzip
import io
import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import time
import zipfile
from datetime import UTC, datetime
from pathlib import Path

if sys.argv[1:2] != ["--workload"]:  # the workloads run on the bare interpreter, without these
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import ExtendedKeyUsageOID
    import stack

HERE = Path(__file__).resolve().parent
OUT = HERE / "results"
FOLDER = Path(os.environ.get("TEST_FOLDER", HERE.anchor)) / "RevenantTest" / "paper"
WORDS = "invoice report meeting budget design review student lecture notes summary project table figure".split()


# ------------------------------------------------------------------ workloads (run as own process)
def text(size, rng, _pool=[]):
    if not _pool:
        _pool.append("".join(" ".join(rng.choices(WORDS, k=12)) + "\n" for _ in range(30_000)).encode())
    at = rng.randrange(len(_pool[0]) - size)
    return _pool[0][at:at + size]


def word(size, rng):
    """A document the way Word stores it: a ZIP package of compressed text and a picture. About `size`
    bytes, random-looking throughout, and recognisable by its first bytes."""
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", text(size, rng))
        z.writestr("word/media/image1.jpeg", b"\xff\xd8\xff\xe0" + rng.randbytes(max(0, size - package.tell() - 1000)))
    return package.getvalue()


def workload(kind, folder):
    rng = random.Random(7)
    folder = Path(folder)
    if kind.startswith("simulator"):
        pause = 0.0 if kind.endswith("full speed") else 0.12
        beside = "copy and delete" in kind  # writes the encrypted copy first, then deletes the original
        from revenant_sim.sandbox import ensure_within_sandbox, open_sandbox
        root, blocked = open_sandbox(FOLDER), 0  # refuses to run without SANDBOX=1
        for p in sorted(root.glob("document_*")):
            ensure_within_sandbox(p, root)
            size = p.stat().st_size
            locked = p.with_name(p.name + ".locked")
            steps = (lambda: locked.write_bytes(os.urandom(size)), p.unlink) if beside else (lambda: p.write_bytes(os.urandom(size)), lambda: p.rename(locked))
            for act in steps:
                for attempt in range(200):
                    try:
                        act()
                        break
                    except PermissionError:
                        blocked += attempt == 0
                        time.sleep(0.01)
            time.sleep(pause)
        sys.exit(min(blocked, 250))
    if kind == "copy 60 photos, one a second":  # compressed images are high-entropy, like ciphertext
        for i in range(60):
            (folder / f"IMG_{i:04d}.jpg").write_bytes(b"\xff\xd8\xff\xe0" + os.urandom(2_500_000))
            time.sleep(1)
    elif kind == "copy 60 photos at once":
        for i in range(60):
            (folder / f"IMG_{i:04d}.jpg").write_bytes(b"\xff\xd8\xff\xe0" + os.urandom(2_500_000))
    elif kind == "edit one document for a minute":
        doc = text(60_000, rng)
        for _ in range(12):
            doc += text(600, rng)
            (folder / "thesis.txt").write_bytes(doc)
            time.sleep(5)
    elif kind == "write 200 text documents, paced":  # the attack's pace and size, ordinary content
        for i in range(200):
            (folder / f"chapter_{i:03d}.txt").write_bytes(text(250_000, rng))
            time.sleep(0.12)
    elif kind == "save 60 documents through a temporary file":  # how office programs save
        for i in range(60):
            temporary = folder / f"~tmp{i:03d}.tmp"
            temporary.write_bytes(text(100_000, rng))
            os.replace(temporary, folder / f"document_{i:03d}.txt")
            time.sleep(0.5)
    elif kind == "save 60 Word documents through a temporary file":
        for i in range(60):
            temporary = folder / f"~tmp{i:03d}.tmp"
            temporary.write_bytes(word(100_000, rng))
            os.replace(temporary, folder / f"document_{i:03d}.docx")
            time.sleep(0.5)
    elif kind == "compress 200 documents in place":  # benign, yet old content vanishes into random-looking bytes
        for p in sorted(folder.glob("document_*.txt")):
            p.with_name(p.name + ".gz").write_bytes(gzip.compress(p.read_bytes()))
            p.unlink()
            time.sleep(0.12)
    elif kind == "unzip 200 small text files":
        z = folder.parent / "source.zip"
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as a:
            for i in range(200):
                a.writestr(f"notes/{i:03d}.txt", text(rng.randint(1000, 9000), rng))
        with zipfile.ZipFile(z) as a:
            a.extractall(folder)
        z.unlink()
    elif kind == "build output, 20 files a second":
        for i in range(1200):
            (folder / f"obj_{i:05d}.o").write_bytes(text(3000, rng) + os.urandom(3000))
            time.sleep(0.05)


# ------------------------------------------------------------------ driver
def install(build: Path, work: Path, run: Path, folder: Path, dry_run: bool = True) -> Path:
    """A private copy of the compiled agent, enrolled with the throwaway server in `run`."""
    agent_dir = work / "agent"
    shutil.copytree(build, agent_dir)
    pki = run / "pki"
    ca_key = serialization.load_pem_private_key((pki / "ca.key").read_bytes(), None)
    ca = x509.load_pem_x509_certificate((pki / "ca.crt").read_bytes())
    key, cert = stack.issue(ca_key, ca, "real-agent", ExtendedKeyUsageOID.CLIENT_AUTH, pki, "real-agent")
    certs = agent_dir / "certs"
    certs.mkdir(exist_ok=True)
    (certs / "agent.pfx").write_bytes(pkcs12.serialize_key_and_certificates(b"agent", key, cert, [ca], serialization.BestAvailableEncryption(b"experiment")))
    shutil.copy(pki / "ca.crt", certs / "ca.crt")
    shutil.copy(pki / "sign.pub", certs / "command-signing.pub")
    (agent_dir / "appsettings.json").write_text(json.dumps({"Logging": {"LogLevel": {"Default": "Information"}}, "Agent": {
        "ProtectedFolders": [str(folder)], "BackendUrl": f"https://localhost:{stack.API_PORT}", "VaultUrl": f"https://localhost:{stack.VAULT_PORT}",
        "EndpointId": 0, "ClientCertPath": "certs/agent.pfx", "ClientCertPassword": "experiment", "CaCertPath": "certs/ca.crt", "CommandPublicKeyPath": "certs/command-signing.pub",
        "VaultToken": json.loads((run / "tokens.json").read_text())["agent"], "BatchIntervalSeconds": 5, "SandboxMode": dry_run, "CaptureNetwork": False, "SpoolDirectory": "spool"}}))
    return agent_dir


def main(build: Path, work: Path):
    if work.exists() or FOLDER.parent.exists():
        sys.exit(f"{work} and {FOLDER.parent} must not exist yet")
    run = work / "server"
    run.mkdir(parents=True)
    FOLDER.mkdir(parents=True)
    env = {**os.environ, "CAPTURE": str(work / "samples.jsonl")}
    server = subprocess.Popen([sys.executable, str(HERE / "stack.py"), str(run), "14400"], env=env)
    while not (run / "ready").exists():
        if server.poll() is not None:
            sys.exit("server failed")
        time.sleep(0.2)

    # The venv's python.exe is a launcher; the server is its child. On one PC the server's own disk
    # writes (the vault) compete with the attacker's in the agent's write counters, so a wrong name
    # that is merely this test set-up has to be told apart from a wrong name that is not.
    out = subprocess.run(["powershell", "-NoProfile", "-Command", f"(Get-CimInstance Win32_Process -Filter 'ParentProcessId={server.pid}').ProcessId"], capture_output=True, text=True).stdout.split()
    server_pids = {f"pid:{x}" for x in [str(server.pid), *out]}

    agent_dir = install(build, work, run, FOLDER)
    log = open(work / "agent.log", "w")
    agent = subprocess.Popen([str(agent_dir / "Revenant.Agent.exe")], cwd=agent_dir, stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)

    def q(sql, *a):
        with sqlite3.connect(run / "experiment.db", timeout=30) as c:
            return c.execute(sql, a).fetchall()

    stamp = lambda t: datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%d %H:%M:%S.%f")
    epoch = lambda s: datetime.fromisoformat(s).replace(tzinfo=UTC).timestamp()
    results = []
    try:
        time.sleep(12)
        assert q("select count(*) from endpoints where client_cn='real-agent'")[0][0] == 1, "agent did not connect"
        rng = random.Random(1)
        # (workload, bytes per file, number of files)
        plan = [("simulator, paced, Word documents", 40_000, 200) for _ in range(3)]
        plan += [("simulator, paced", size, 200) for _ in range(3) for size in (4_000, 40_000, 250_000, 1_000_000)]
        plan += [("simulator, full speed", size, 200) for _ in range(3) for size in (40_000, 250_000)]
        plan += [("simulator, copy and delete, paced", 40_000, 200) for _ in range(3)]
        plan += [("simulator, paced, two minutes", 40_000, 900) for _ in range(3)]
        benign = ["edit one document for a minute", "unzip 200 small text files", "copy 60 photos, one a second", "copy 60 photos at once", "build output, 20 files a second",
                  "write 200 text documents, paced", "save 60 documents through a temporary file", "compress 200 documents in place", "save 60 Word documents through a temporary file"]
        if os.environ.get("PLAN") == "benign":  # several lanes at once: each its own agent, server and folder
            plan = [(b, None, 200) for b in benign]
        if os.environ.get("PLAN") == "added":  # what round 2 added, for a run on the first version of the code
            plan = [("simulator, paced", 1_000_000, 200), ("simulator, copy and delete, paced", 40_000, 200), ("simulator, paced, two minutes", 40_000, 900), (benign[6], None, 200),
                    ("simulator, paced, Word documents", 40_000, 200), (benign[8], None, 200)]
        if os.environ.get("QUICK"):
            plan = [("simulator, full speed", 40_000, 200), ("simulator, paced, Word documents", 40_000, 200), (benign[8], None, 200)]
        for kind, size, count in plan:
            for p in sorted(FOLDER.rglob("*"), key=lambda p: -len(p.parts)):
                p.unlink() if p.is_file() else p.rmdir()
            if size or kind.startswith(("compress", "save")):
                make, suffix = (word, "docx") if "Word" in kind else (text, "txt")
                for i in range(count):
                    (FOLDER / f"document_{i:03d}.{suffix}").write_bytes(make(size or 100_000, rng))
            time.sleep(50)  # the backup copies land, and the 30 s model window and 35 s incident window empty
            present = {str(f) for f in FOLDER.rglob("*")}
            start = time.time()
            p = subprocess.Popen([sys._base_executable, str(Path(__file__).resolve()), "--workload", kind, str(FOLDER)], creationflags=subprocess.CREATE_NO_WINDOW,
                                 env={**os.environ, "SANDBOX": "1", "PYTHONPATH": str(HERE.parents[2] / "sim" / "src")})
            p.wait(400)
            blocked = p.returncode
            assert size or blocked == 0, f"workload failed: {kind}"
            ended = time.time()
            time.sleep(38)  # the 30 s window slides past the last write
            locked = sorted(f.stat().st_mtime for f in FOLDER.glob("*.locked"))
            first_write = locked[0] if locked else start
            found = q("select ts, score, model_kind from detections where ts>=? order by ts", stamp(start))
            dets = [(t, s) for t, s, k in found if k == "behaviour"]  # the model's scores
            ruled = [epoch(t) for t, _, k in found if k == "rule"]
            modelled = [epoch(t) for t, s in dets if s >= 0.85]
            hits = sorted(ruled + modelled)
            term = q("select c.target, c.args, c.acked_at from commands c where c.kind='terminate' and c.issued_at>=? order by c.id limit 1", stamp(start))
            ack = epoch(term[0][2]) if term and term[0][2] else None
            sent = q("select kind, target from commands where issued_at>=?", stamp(start))
            back = {t for k, t in sent if k == "restore"}
            # Did recovery choose the right version? The last one backed up before this run started.
            original = {v["path"]: v["sha256"] for v in (json.loads(x) for x, in q("select payload from events where type='file_version' and ts<? order by id", stamp(start))) if v["path"] in present}
            plan_rows = q("select f.path, f.clean_sha256, f.status from recovery_files f join recovery_jobs j on j.id=f.job_id join incidents i on i.id=j.incident_id where i.opened_at>=?", stamp(start))
            row = {"start": start, "end": time.time(), "workload": kind, "file_size": size, "duration_s": ended - start, "operations_blocked_by_agent": blocked if size else None, "samples": len(dets), "max_score": max((s for _, s in dets), default=None),
                   "rule_respond_after_s": ruled[0] - first_write if ruled else None, "model_respond_after_s": modelled[0] - first_write if modelled else None,
                   "files_lost_before_respond": sum(m <= hits[0] for m in locked) if hits and size else None,
                   "original_files": count if size or kind.startswith(("compress", "save")) else 0,
                   "backed_up_files": len(original),
                   "samples_at_050": sum(s >= 0.5 for _, s in dets), "samples_at_085": len(modelled),
                   "respond_after_s": hits[0] - first_write if hits else None, "respond_after_end_s": hits[0] - ended if hits else None,
                   "max_score_during": max((s for t, s in dets if epoch(t) <= ended), default=None), "scores": [[round(epoch(t) - first_write, 1), round(s, 4)] for t, s in dets],
                   "terminate_after_s": ack - first_write if ack else None,
                   "files": len(locked) if size else None, "files_lost_before_terminate": sum(m <= ack for m in locked) if ack and size else None,
                   "commands": {k: sum(x == k for x, _ in sent) for k in sorted({x for x, _ in sent})},
                   "originals_deleted": sum(k == "delete" and t in original for k, t in sent),
                   "copies_deleted_whose_original_was_not_restored": sum(k == "delete" and t.endswith(".locked") and t.removesuffix(".locked") not in back for k, t in sent),
                   "restores_of_files_that_existed": sum(p in original and h is not None for p, h, _ in plan_rows),
                   "restores_to_the_version_before_the_run": sum(p in original and h == original[p] for p, h, _ in plan_rows),
                   "no_clean_version": sum(s == "no_clean_version" for *_, s in plan_rows),
                   "writer_pid": p.pid, "named": term[0][0] if term else None, "named_image": json.loads(term[0][1]).get("image") if term else None,
                   "named_the_writer": term[0][0] == f"pid:{p.pid}" if term else None, "named_the_test_server": term[0][0] in server_pids if term else None}
            results.append(row)
            print(row, flush=True)
            (OUT / os.environ.get("RESULT", "agent.json")).write_text(json.dumps(results, indent=1))
    finally:
        agent.terminate()
        (run / "stop").write_text("")
        server.wait(20)
        log.close()
        shutil.rmtree(FOLDER.parent, ignore_errors=True)
        if not os.environ.get("QUICK") and (work / "samples.jsonl").exists():
            shutil.copy(work / "samples.jsonl", OUT / os.environ.get("RESULT", "agent.json").replace(".json", "_samples.jsonl"))
    print("DONE")


if __name__ == "__main__":
    if sys.argv[1] == "--workload":
        workload(sys.argv[2], sys.argv[3])
    else:
        main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
