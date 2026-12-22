"""What the compiled Windows agent does with commands it should refuse.

The agent runs against a throwaway server, in its dry-run mode. Commands are placed straight into the
server's queue, as an attacker who controls the network path or the database could, and the agent's own
acknowledgement says what it did with each. Every command is harmless: it names a process that does
not exist, and dry-run mode only logs it.

  .venv\\Scripts\\python.exe exp_forge.py <agent build folder> <empty work folder>
"""

import base64
import json
import secrets
import shutil
import sqlite3
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID

import exp_agent
import stack

OUT = Path(__file__).resolve().parent / "results" / "forged.json"


def main(build: Path, work: Path):
    run, folder = work / "server", work / "protected"
    run.mkdir(parents=True)
    folder.mkdir()
    server = subprocess.Popen([sys.executable, str(Path(stack.__file__)), str(run), "600"])
    while not (run / "ready").exists():
        time.sleep(0.2)
    agent_dir = exp_agent.install(build, work, run, folder)
    agent = subprocess.Popen([str(agent_dir / "Revenant.Agent.exe")], cwd=agent_dir, stdout=open(work / "agent.log", "w"), stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)

    def q(sql, *a):
        with sqlite3.connect(run / "experiment.db", timeout=30) as c:
            return c.execute(sql, a).fetchall()

    key = serialization.load_pem_private_key((run / "pki" / "sign.key").read_bytes(), None)
    try:
        while not q("select id from endpoints"):
            time.sleep(0.5)
        me = q("select id from endpoints")[0][0]

        def command(endpoint=me, age=timedelta(0), nonce=None, signer=key, alter=None):
            body = {"args": {}, "endpoint_id": endpoint, "issued_at": (datetime.now(UTC) - age).isoformat(timespec="seconds"),
                    "kind": "terminate", "nonce": secrets.token_hex(16) if nonce is None else nonce, "target": "pid:424242"}
            dump = lambda b: json.dumps(b, sort_keys=True, separators=(",", ":")).encode()
            signature = signer.sign(dump(body))
            return base64.b64encode(dump({**body, **(alter or {})})).decode(), base64.b64encode(signature).decode()

        genuine = command()
        cases = [("genuine command", genuine), ("the same command delivered again", genuine), ("one field altered", command(alter={"target": "pid:1234"})),
                 ("signed with another key", command(signer=ed25519.Ed25519PrivateKey.generate())), ("meant for another PC", command(endpoint=me + 1)),
                 ("issued 20 minutes ago", command(age=timedelta(minutes=20))), ("issued 20 minutes in the future", command(age=timedelta(minutes=-20))), ("without a nonce", command(nonce=""))]
        for _, (payload, signature) in cases:
            q("insert into commands (endpoint_id, kind, target, args, signed_payload, signature, status, issued_at) values (?, 'terminate', 'pid:424242', '{}', ?, ?, 'pending', ?)",
              me, payload, signature, datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S.%f"))
        end = time.time() + 60
        while time.time() < end and q("select count(*) from commands where status='acked'")[0][0] < len(cases):
            time.sleep(0.5)
        rows = q("select success, result from commands order by id")
        out = [{"case": label, "carried_out": bool(ok), "answer": result} for (label, _), (ok, result) in zip(cases, rows)]
        OUT.write_text(json.dumps(out, indent=1))
        print(json.dumps(out, indent=1))
    finally:
        agent.terminate()
        (run / "stop").write_text("")
        server.wait(20)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
