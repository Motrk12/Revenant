"""End-to-end system experiments for the paper, over mutual TLS on loopback.

The client stands in for the Windows agent and behaves like it: it long-polls for commands, verifies
every Ed25519 signature, endpoint id and nonce before acting, and backs up *every* write to the vault,
the attacker's output included, so recovery has to pick the right version. The attack is the project's
harmless simulator (random bytes + rename) inside a sandbox folder. No malware, no real process.

Each run uses a new endpoint with its own certificate, so the default limit of 25 commands per 60 s
per endpoint stays in force without the runs disturbing each other.

  .venv\\Scripts\\python.exe exp_system.py <empty work folder>
"""

import base64
import hashlib
import json
import os
import random
import shutil
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx
import numpy as np
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

os.environ["SANDBOX"] = "1"
import stack  # noqa: E402
from revenant_backend.security.signing import InvalidSignature, load_public_key, verify  # noqa: E402
from revenant_sim import encryptor  # noqa: E402
from revenant_sim.sandbox import ensure_within_sandbox, open_sandbox  # noqa: E402
from revenant_sim.scenario import default_behaviour_features  # noqa: E402

OUT = Path(__file__).resolve().parent / "results"
OUT.mkdir(exist_ok=True)
WORK = Path(sys.argv[1]).resolve()
RUN = WORK / "server"
API, VAULT, CONSOLE = (f"https://127.0.0.1:{stack.API_PORT}", f"https://127.0.0.1:{stack.VAULT_PORT}", f"http://127.0.0.1:{stack.CONSOLE_PORT}")
FEATURES = default_behaviour_features()  # a recorded Sodinokibi write sequence from RanSAP
sha = lambda b: hashlib.sha256(b).hexdigest()
iso = lambda: datetime.now(UTC).isoformat()


class Agent:
    def __init__(self, name):
        pki = RUN / "pki"
        ca_key = serialization.load_pem_private_key((pki / "ca.key").read_bytes(), None)
        ca = x509.load_pem_x509_certificate((pki / "ca.crt").read_bytes())
        stack.issue(ca_key, ca, name, ExtendedKeyUsageOID.CLIENT_AUTH, pki, name)
        self.name, self.public = name, load_public_key(pki / "sign.pub")
        self.tokens = json.loads((RUN / "tokens.json").read_text())
        ctx = ssl.create_default_context(cafile=str(pki / "ca.crt"))
        ctx.load_cert_chain(str(pki / f"{name}.crt"), str(pki / f"{name}.key"))
        self.http = httpx.Client(base_url=API, verify=ctx, timeout=300)
        self.poll = httpx.Client(base_url=API, verify=ctx, timeout=300)
        self.vault = httpx.Client(base_url=VAULT, verify=ssl.create_default_context(cafile=str(pki / "ca.crt")), timeout=300,
                                  headers={"Authorization": f"Bearer {self.tokens['agent']}"})
        self.root = open_sandbox(WORK / "sandbox" / name)
        self.id = self.post([])["endpoint_id"]
        time.sleep(0.3)  # the server commits a registration just after answering it
        self.nonces, self.log, self.rejected, self.failures, self.done = set(), [], 0, 0, threading.Event()

    def post(self, events, features=()):
        r = self.http.post("/api/v1/events", json={"hostname": self.name, "os_version": "Windows 11", "agent_version": "exp", "captured_at": iso(),
                                                    "events": events, "features": list(features), "suspect": next((f["suspect"] for f in features if f.get("suspect")), None)})
        r.raise_for_status()
        return r.json()

    def push(self, path, data):
        r = self.vault.post("/v1/versions/stream", params={"endpoint_id": self.id, "path": str(path), "sha256": sha(data)}, content=data)
        r.raise_for_status()

    def backup(self, path, data, ratio, previous=None):  # the test files are plain text: no known format, before or after
        self.push(path, data)
        payload = {"path": str(path), "sha256": sha(data), "size_bytes": len(data), "high_entropy_ratio": ratio, "format": ""}
        return {"type": "file_version", "ts": iso(), "payload": payload | ({"previous_path": str(previous)} if previous else {})}

    def prepare(self, count, size):
        files = encryptor.create_victim_files(self.root, count, size)
        self.clean = {str(p): sha(p.read_bytes()) for p in files}
        self.post([self.backup(p, p.read_bytes(), 0.0) for p in files])

    def encrypt(self, backed_up=True):
        """The simulator's rewrite and rename, with the events and backups the agent would produce."""
        events, self.locked = [], []
        for item in encryptor.encrypt(self.root):
            data = Path(item.locked).read_bytes()
            events += self.seen(item.original, item.locked, data, backed_up)
            self.locked.append(item.locked)
        return events

    def seen(self, original, locked, data, backed_up=True):
        """What the agent reports for one file that was rewritten and then renamed."""
        versions = [self.backup(original, data, 1.0), self.backup(locked, data, 1.0, previous=original)] if backed_up else []
        return [*versions, {"type": "file", "ts": iso(), "payload": {"path": original, "kind": "Modified"}},
                {"type": "file", "ts": iso(), "payload": {"path": locked, "kind": "Renamed", "old_path": original}}]

    def slow_attack(self, seconds, report_model):
        """One file a second, reported in 5 s batches. The model's verdict comes with the last batch,
        if at all: that is the moment `d` at which the attack is detected."""
        self.locked, batch, started = [], [], time.time()
        for i, path in enumerate(sorted(self.clean)[:seconds]):
            path = ensure_within_sandbox(Path(path), self.root)
            data, locked = os.urandom(path.stat().st_size), path.with_name(path.name + ".locked")
            path.write_bytes(data)
            path.rename(locked)
            batch += self.seen(str(path), str(locked), data)
            self.locked.append(str(locked))
            if i % 5 == 4 and i + 1 < seconds:
                self.post(batch)
                batch = []
            time.sleep(max(0, started + i + 1 - time.time()))
        self.report(batch, features=report_model)

    def report(self, events, image="revenant_sim_encryptor.exe", features=True, pid=424242):
        sample = {"kind": "behaviour", "values": FEATURES, "technique_hint": "T1486",
                  "suspect": {"pid": pid, "image": image, "path": rf"C:\Sandbox\{image}", "started_at": "2026-01-01T00:00:00+00:00", "write_bytes": 1}}
        return self.post(events, [sample] if features else [])

    def execute(self, c):
        body = verify(self.public, c["signed_payload"], c["signature"])  # raises when altered
        if body["endpoint_id"] != self.id or body["nonce"] in self.nonces:
            raise InvalidSignature
        self.nonces.add(body["nonce"])
        kind, target = body["kind"], body["target"]
        if kind == "restore":
            data = base64.b64decode(body["args"]["content_base64"])
            ensure_within_sandbox(Path(target), self.root).write_bytes(data)
            return kind, sha(Path(target).read_bytes())
        if kind == "delete":
            ensure_within_sandbox(Path(target), self.root).unlink(missing_ok=True)
            return kind, "deleted"
        return kind, f"simulated:{kind}"  # no real process, service or firewall rule is touched

    def obey(self):
        """The agent's command loop: long-poll, verify, execute, acknowledge."""
        while not self.done.is_set():
            r = self.poll.get("/api/v1/commands", params={"wait": "true"})
            if r.status_code >= 500:  # the agent backs off for one 5 s cycle, then asks again
                self.failures += 1
                time.sleep(5)
                continue
            got = time.perf_counter()
            for c in r.json()["commands"]:
                try:
                    kind, result = self.execute(c)
                    ok = True
                except InvalidSignature:
                    kind, result, ok = "rejected", "signature rejected", False
                    self.rejected += 1
                if self.poll.post("/api/v1/commands/ack", json={"command_id": c["id"], "success": ok, "result": result}).status_code >= 500:
                    self.failures += 1  # the agent logs a failed acknowledgement and carries on
                self.log.append((kind, got, time.perf_counter()))

    def intact(self):
        return sum(Path(p).is_file() and sha(Path(p).read_bytes()) == h for p, h in self.clean.items())

    def attack(self, expect_restores, timeout=240, **kw):
        """Encrypt, report, obey; return what happened and when, in ms after the report was sent."""
        damaged_events = self.encrypt(kw.pop("backed_up", True))
        self.loop = threading.Thread(target=self.obey, daemon=True)
        self.loop.start()
        # The long-poll is already waiting when the attack is reported. The server looks for commands
        # every 0.5 s, so a fixed wait would always hit the same moment of that cycle: spread it out.
        time.sleep(0.3 + random.random() * 0.5)
        start = time.perf_counter()
        for _ in range(60):
            try:
                reply = self.report(damaged_events, **kw)
                break
            except httpx.HTTPStatusError:  # the agent keeps the batch and sends it again next cycle
                self.failures += 1
                time.sleep(5)
        answered = time.perf_counter()
        end = time.time() + timeout
        while time.time() < end and sum(k == "restore" for k, *_ in self.log) < expect_restores:
            time.sleep(0.002)
        time.sleep(0.3)
        self.done.set()
        ms = lambda x: (x - start) * 1000
        restores = [a for k, _, a in self.log if k == "restore"]
        first = [a for k, _, a in self.log if k == "terminate"]
        back = sorted(restores)
        return {"score": reply["detections"][0]["score"], "verdict": reply["detections"][0]["verdict"], "reply_ms": ms(answered),
                "terminate_ms": ms(first[0]) if first else None, "restored_ms": ms(max(restores)) if restores else None,
                "first_restored_ms": ms(back[0]) if back else None,
                "restores": len(restores), "deletes": sum(k == "delete" for k, *_ in self.log), "rejected": self.rejected, "server_errors": self.failures,
                "intact": self.intact(), "files": len(self.clean), "locked_left": sum(Path(p).exists() for p in self.locked)}


def stats(v):
    v = np.asarray(v, float)
    return {"n": len(v), "min": v.min(), "median": float(np.median(v)), "mean": v.mean(), "p95": float(np.percentile(v, 95)), "max": v.max(), "sd": v.std(ddof=1) if len(v) > 1 else 0.0}


def q(sql, *a, db=None):
    with sqlite3.connect(db or RUN / "experiment.db") as c:
        return c.execute(sql, a).fetchall()


def late(out):
    """Attacks of 1 file/s that are detected only at `d`, in parallel (nothing here is timed)."""
    cases = [(d, i) for d in (10, 20, 30, 40, 50, 60) for i in range(3)]
    model_only = os.environ.get("REVENANT_TURNED_FILES_TO_RESPOND") == "0"
    agents = {}
    for d, i in cases:
        agents[d, i] = Agent(f"late-{d}-{i}")
        agents[d, i].prepare(d, 4096)
    time.sleep(45)

    def run(d, i):
        a = agents[d, i]
        threading.Thread(target=a.obey, daemon=True).start()
        a.slow_attack(d, report_model=model_only)
        time.sleep(12)
        a.done.set()

    threads = [threading.Thread(target=run, args=c) for c in cases]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    out["late"] = [{"detected_after_s": d, "files": d, "intact": a.intact(), "only_copy_kept": sum(Path(p).exists() for p in a.locked),
                    "errors": a.failures, "detections": q("select model_kind, count(*) from detections where endpoint_id=? and score>=0.85 group by model_kind", a.id)}
                   for (d, _), a in agents.items()]
    print(json.dumps(out["late"]), flush=True)


def main():
    if WORK.exists():
        sys.exit("the work folder must not exist yet")
    RUN.mkdir(parents=True)
    server = subprocess.Popen([sys.executable, str(Path(stack.__file__)), str(RUN), "7200", os.environ.get("JOURNAL", "default")])
    while not (RUN / "ready").exists():
        if server.poll() is not None:
            sys.exit("server failed to start")
        time.sleep(0.2)
    out = {"started": iso()}
    operator = httpx.Client(base_url=CONSOLE, timeout=60, headers={"X-Operator-Token": json.loads((RUN / "tokens.json").read_text())["operator"]})
    try:
        # ---- every baseline is backed up first, then left to age past the 35 s evidence window
        plan = [("main", 8, 4096, i) for i in range(30)]
        plan += [("files", n, 16384, i) for n in (1, 8, 32, 128, 512) for i in range(5)]
        plan += [("size", 16, s, i) for s in (4096, 65536, 1048576, 4194304) for i in range(5)]
        if os.environ.get("QUICK"):
            plan = [x for x in plan if x[3] == 0 and x[1] <= 32 and x[2] <= 65536]
        only_files = os.environ.get("ONLY") == "files"  # the before/after comparison of the database fix
        if only_files:
            plan = [x for x in plan if x[0] == "files" and x[1] <= 128 and x[3] < 3]
        if os.environ.get("ONLY") == "late":  # how much comes back when detection itself comes late
            return late(out)
        guards = os.environ.get("ONLY") == "guards"  # guardrails and security probes, without the timed runs
        if guards:
            plan = [x for x in plan if x[0] == "main"][:5]
        agents = []
        for group, n, size, i in plan:
            a = Agent(f"{group}-{n}-{size}-{i}")
            a.prepare(n, size)
            agents.append(a)
        print("baselines ready", len(agents), flush=True)
        time.sleep(40)
        rows = []
        for (group, n, size, i), a in zip(plan, agents):
            r = {"group": group, "n": n, "size": size, "endpoint": a.id, **a.attack(n)}
            inc = q("select id, opened_at from incidents where endpoint_id=?", a.id)
            r["incidents"] = len(inc)
            rows.append(r)
            shutil.rmtree(a.root, ignore_errors=True)
            if i == 0:
                print(r, flush=True)
        out["runs"] = rows
        if only_files:
            return
        ts = "(julianday(%s)-julianday(%s))*86400000.0"
        main_ids = ",".join(str(r["endpoint"]) for r in rows if r["group"] == "main")
        out["main"] = {k: stats([r[k] for r in rows if r["group"] == "main"]) for k in ("reply_ms", "terminate_ms", "restored_ms")}
        for label, sql in {
            "decide_ms": f"select {ts % ('c.issued_at', 'd.ts')} from commands c join actions a on a.id=c.action_id join detections d on d.id=a.detection_id where c.endpoint_id in ({main_ids})",
            "deliver_ms": f"select {ts % ('delivered_at', 'issued_at')} from commands where endpoint_id in ({main_ids})",
            "ack_ms": f"select {ts % ('acked_at', 'issued_at')} from commands where endpoint_id in ({main_ids})",
            "incident_to_last_restore_ms": f"select {ts % ('max(c.acked_at)', 'i.opened_at')} from incidents i join commands c on c.endpoint_id=i.endpoint_id and c.kind='restore' where i.endpoint_id in ({main_ids}) group by i.id",
        }.items():
            out["main"][label] = stats([x[0] for x in q(sql)])
        out["recovery"] = dict(q("select status, count(*) from recovery_files group by status"))
        out["totals"] = {"runs": len(rows), "files": sum(r["files"] for r in rows), "intact": sum(r["intact"] for r in rows), "rejected": sum(r["rejected"] for r in rows)}
        print(out["main"], out["totals"], out["recovery"], flush=True)

        # ---- files younger than the evidence window, with and without a clean version
        fresh = Agent("fresh")
        fresh.prepare(8, 4096)
        out["fresh_files"] = fresh.attack(8)
        unseen = Agent("unseen")
        files = encryptor.create_victim_files(unseen.root, 8, 4096)
        unseen.clean = {str(p): sha(p.read_bytes()) for p in files}  # never backed up before the attack
        out["never_backed_up"] = unseen.attack(8, timeout=4)
        out["never_backed_up"]["status"] = dict(q("select f.status, count(*) from recovery_files f join recovery_jobs j on j.id=f.job_id join incidents i on i.id=j.incident_id where i.endpoint_id=? group by f.status", unseen.id))
        print("fresh", out["fresh_files"], "\nunseen", out["never_backed_up"], flush=True)

        # ---- modes
        out["modes"] = {}
        trio = []
        for mode in ("autonomous", "semi_auto", "manual"):
            a = Agent(f"mode-{mode}")
            a.prepare(8, 4096)
            trio.append((mode, a))
        time.sleep(40)
        for mode, a in trio:
            operator.post("/api/v1/mode", json={"mode": mode}).raise_for_status()
            r = a.attack(8 if mode != "manual" else 0, timeout=20)
            r["actions"] = [list(x) for x in q("select a.kind, a.result, count(*) from actions a join incidents i on i.id=a.incident_id where i.endpoint_id=? group by a.kind, a.result", a.id)]
            inc = q("select id from incidents where endpoint_id=?", a.id)[0][0]
            if mode != "autonomous":
                a.done.clear()
                if not a.loop.is_alive():  # normally its long-poll is still open and carries on
                    threading.Thread(target=a.obey, daemon=True).start()
                resp = operator.post(f"/api/v1/incidents/{inc}/approve", json={})
                r["approve"] = resp.json() if resp.status_code < 300 else [resp.status_code, resp.text]
                time.sleep(5)
                a.done.set()
                r["intact_after_approval"], r["locked_after_approval"] = a.intact(), sum(Path(p).exists() for p in a.locked)
            out["modes"][mode] = r
            print(mode, r, flush=True)
        operator.post("/api/v1/mode", json={"mode": "autonomous"}).raise_for_status()

        # ---- guardrails
        crit = Agent("critical")
        rep = crit.report([], image="lsass.exe")
        got = crit.poll.get("/api/v1/commands", params={"wait": "false"}).json()["commands"]
        out["critical_process"] = {"score": rep["detections"][0]["score"], "commands": [c["kind"] for c in got],
                                   "actions": [list(x) for x in q("select a.kind, a.result from actions a join incidents i on i.id=a.incident_id where i.endpoint_id=?", crit.id)]}
        burst, per_round, t0 = Agent("burst"), [], time.time()
        for i in range(40):  # 40 different programs: the same order is not given twice anyway
            burst.report([], image=f"program_{i}.exe", pid=1000 + i)
            cs = burst.poll.get("/api/v1/commands", params={"wait": "false"}).json()["commands"]
            per_round.append(len(cs))
        out["rate_limit"] = {"reports": 40, "requested": 80, "issued": sum(per_round), "seconds": time.time() - t0,
                             "suppressed": q("select count(*) from actions a join incidents i on i.id=a.incident_id where i.endpoint_id=? and a.result='rate_limited'", burst.id)[0][0]}
        # a second attacker on a PC whose first recovery already used the whole budget
        again = Agent("second-wave")
        again.prepare(32, 4096)
        time.sleep(40)
        first = again.attack(32)
        rep = again.report([], image="second_encryptor.exe", pid=424243)
        out["second_wave"] = {"first_restores": first["restores"], "actions": [list(x) for x in q("select a.kind, a.target, a.result from actions a join incidents i on i.id=a.incident_id where i.endpoint_id=? order by a.id desc limit 2", again.id)]}
        print(out["critical_process"], out["rate_limit"], out["second_wave"], flush=True)

        # ---- security probes
        p = out["probes"] = {}
        pki = RUN / "pki"
        trust = ssl.create_default_context(cafile=str(pki / "ca.crt"))
        def attempt(f):
            try:
                r = f()
                return f"HTTP {r.status_code}"
            except httpx.HTTPError as e:
                return f"refused ({type(e).__name__})"
        p["agent API without a client certificate"] = attempt(lambda: httpx.get(f"{API}/api/v1/commands", verify=trust))
        rk, rc = stack.make_ca("Experiment CA")  # same name, different key
        stack.issue(rk, rc, crit.name, ExtendedKeyUsageOID.CLIENT_AUTH, WORK, "rogue")
        rogue = ssl.create_default_context(cafile=str(pki / "ca.crt"))
        rogue.load_cert_chain(str(WORK / "rogue.crt"), str(WORK / "rogue.key"))
        p["agent API with a certificate from another CA"] = attempt(lambda: httpx.get(f"{API}/api/v1/commands", verify=rogue))
        v = fresh.vault
        some = q("select id, path from versions where endpoint_id=? limit 1", fresh.id, db=next((RUN / "vault").rglob("*.db")))[0] if list((RUN / "vault").rglob("*.db")) else (1, "x")
        p["vault list with the agent token"] = attempt(lambda: v.get("/v1/versions", params={"endpoint_id": fresh.id, "path": some[1]}))
        p["vault read with the agent token"] = attempt(lambda: v.get(f"/v1/versions/{some[0]}/content"))
        p["vault delete with the agent token"] = attempt(lambda: v.delete(f"/v1/versions/{some[0]}"))
        p["vault push with a false hash"] = attempt(lambda: v.post("/v1/versions/stream", params={"endpoint_id": fresh.id, "path": "x", "sha256": "0" * 64}, content=b"data"))
        p["vault push under another PC's id (agent token)"] = attempt(lambda: v.post("/v1/versions/stream", params={"endpoint_id": crit.id, "path": "x", "sha256": sha(b"data")}, content=b"data"))
        # one altered field in a genuine command
        fresh.report([], image="probe.exe")
        c = fresh.poll.get("/api/v1/commands", params={"wait": "false"}).json()["commands"][0]
        body = json.loads(base64.b64decode(c["signed_payload"]))
        forged = dict(c, signed_payload=base64.b64encode(json.dumps({**body, "kind": "delete"}, sort_keys=True, separators=(",", ":")).encode()).decode())
        for label, cmd in (("command with one altered field", forged), ("genuine command, first delivery", c), ("the same command replayed", c)):
            try:
                fresh.execute(cmd)
                p[label] = "accepted"
            except InvalidSignature:
                p[label] = "rejected"
        # the audit chain, on copies of the database
        from revenant_backend.services.audit import verify_chain
        from sqlalchemy import create_engine
        from sqlalchemy.orm import Session
        def chain(sql=None):
            copy = WORK / "tamper.db"
            with sqlite3.connect(RUN / "experiment.db") as a, sqlite3.connect(copy) as b:
                a.backup(b)
                if sql:
                    b.execute(sql)
                    b.commit()
            a.close(); b.close()
            e = create_engine(f"sqlite:///{copy.as_posix()}")
            with Session(e) as s:
                ok = verify_chain(s)
            e.dispose()
            copy.unlink()
            return "intact" if ok else "broken"
        n = q("select count(*) from actions")[0][0]
        mid = q("select id from actions order by id limit 1 offset ?", n // 2)[0][0]
        p["audit entries"] = n
        p["audit chain, untouched"] = chain()
        p["audit chain, one target edited"] = chain(f"update actions set target='x' where id={mid}")
        p["audit chain, one entry removed"] = chain(f"delete from actions where id={mid}")
        p["audit chain, last five entries removed"] = chain("delete from actions where id in (select id from actions order by id desc limit 5)")
        print(json.dumps(p, indent=1), flush=True)
    finally:
        (OUT / os.environ.get("RESULT", "system.json")).write_text(json.dumps(out, indent=1, default=float))
        (RUN / "stop").write_text("")
        server.wait(20)
    print("DONE")


if __name__ == "__main__":
    main()
