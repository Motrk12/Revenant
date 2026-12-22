"""The compiled Windows agent really puts the files back.

In every other live run the agent only logs its commands. Here it carries them out, which is safe
because the server runs in manual mode: it issues nothing by itself, and the one thing the "operator"
(this script) asks for is the restore of the attacked files. Afterwards the disk is compared, byte for
byte, with what was there before the simulator ran.

  .venv\\Scripts\\python.exe exp_restore.py <agent build folder> <empty work folder>
"""

import hashlib
import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import httpx

import exp_agent
import stack

OUT = Path(__file__).resolve().parent / "results" / "real_restore.json"


def main(build: Path, work: Path):
    run, folder = work / "server", exp_agent.FOLDER
    if work.exists() or folder.parent.exists():
        sys.exit(f"{work} and {folder.parent} must not exist yet")
    run.mkdir(parents=True)
    folder.mkdir(parents=True)
    server = subprocess.Popen([sys.executable, str(Path(stack.__file__)), str(run), "1200"])
    while not (run / "ready").exists():
        time.sleep(0.2)
    operator = httpx.Client(base_url=f"http://127.0.0.1:{stack.CONSOLE_PORT}", timeout=120,
                            headers={"X-Operator-Token": json.loads((run / "tokens.json").read_text())["operator"]})
    operator.post("/api/v1/mode", json={"mode": "manual"}).raise_for_status()  # before the agent connects
    agent_dir = exp_agent.install(build, work, run, folder, dry_run=False)
    agent = subprocess.Popen([str(agent_dir / "Revenant.Agent.exe")], cwd=agent_dir, stdout=open(work / "agent.log", "w"), stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)

    def q(sql, *a):
        with sqlite3.connect(run / "experiment.db", timeout=30) as c:
            return c.execute(sql, a).fetchall()

    digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
    out = []
    try:
        time.sleep(12)
        for size in (40_000, 250_000):
            for p in folder.iterdir():
                p.unlink()
            rng = random.Random(size)
            before = {}
            for i in range(200):
                p = folder / f"document_{i:03d}.txt"
                p.write_bytes(exp_agent.text(size, rng))
                before[p] = digest(p)
            time.sleep(50)
            last = q("select coalesce(max(id), 0) from detections")[0][0]
            subprocess.run([sys._base_executable, str(Path(exp_agent.__file__)), "--workload", "simulator, paced", str(folder)], creationflags=subprocess.CREATE_NO_WINDOW,
                           env={**os.environ, "SANDBOX": "1", "PYTHONPATH": str(Path(__file__).resolve().parents[3] / "sim" / "src")})
            damaged = sum(digest(p) != h for p, h in before.items())
            time.sleep(8)
            found = q("select id, model_kind from detections where id>? and score>=0.85 order by id limit 1", last)
            held = q("select count(*) from actions where result='awaiting_approval'")[0][0]
            issued_before = q("select count(*) from commands")[0][0]
            t0 = time.time()
            answer = operator.post(f"/api/v1/detections/{found[0][0]}/restore")
            answer.raise_for_status()
            while time.time() - t0 < 120 and any(digest(p) != h for p, h in before.items()):
                time.sleep(0.1)
            out.append({"file_size": size, "files": len(before), "damaged": damaged, "detected_by": found[0][1], "actions_held_for_approval": held,
                        "commands_before_the_request": issued_before, "identical_after_restore": sum(digest(p) == h for p, h in before.items()), "seconds": time.time() - t0})
            print(out[-1], flush=True)
            time.sleep(5)
        kinds = dict(q("select kind, count(*) from commands group by kind"))
        assert set(kinds) <= {"restore"}, kinds
        verified = q("select count(*) from recovery_files where status='restored'")[0][0]
        OUT.write_text(json.dumps({"runs": out, "commands": kinds, "verified_by_the_server": verified}, indent=1))
        print(kinds, verified)
    finally:
        agent.terminate()
        (run / "stop").write_text("")
        server.wait(20)
        shutil.rmtree(folder.parent, ignore_errors=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
