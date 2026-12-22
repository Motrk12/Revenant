"""Counts each attacked file once, and checks every stop order, not only the first. An attack that
outlasts the 35 s incident window opens a second incident, which orders the same files restored again,
so restore orders can exceed the files; and a later alarm may name another process than the first.

  .venv\\Scripts\\python.exe recount.py <result.json> <work folder of that run>
"""

import json
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path

result, work = Path(sys.argv[1]), Path(sys.argv[2])
stamp = lambda t: datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%d %H:%M:%S.%f")
rows = json.loads(result.read_text())
with sqlite3.connect(work / "server" / "experiment.db") as c:
    for x in rows:
        before = {}
        for (p,) in c.execute("select payload from events where type='file_version' and ts<? order by id", (stamp(x["start"]),)):
            v = json.loads(p)
            if not v["path"].endswith(".locked"):
                before[v["path"]] = v["sha256"]
        plan = c.execute("select f.path, f.clean_sha256 from recovery_files f join recovery_jobs j on j.id=f.job_id join incidents i on i.id=j.incident_id where i.opened_at>=? and i.opened_at<?", (stamp(x["start"]), stamp(x["end"]))).fetchall()
        right = {p for p, h in plan if h is not None and before.get(p) == h}
        wrong = {p for p, h in plan if h is not None and p in before and before[p] != h}
        x["originals_restored"], x["restored_to_another_version"] = len(right), len(wrong)
        stops = c.execute("select target, args from commands where kind='terminate' and issued_at>=? and issued_at<? order by id", (stamp(x["start"]), stamp(x["end"]))).fetchall()
        x["stop_orders"] = [[t, json.loads(a).get("image"), t == f"pid:{x['writer_pid']}"] for t, a in stops]
        print(x["workload"], x["file_size"], "| orders", x["commands"].get("restore", 0), "| originals", x["original_files"], "| restored", len(right), "| to another version", len(wrong), "| stopped", [(i, ok) for _, i, ok in x["stop_orders"]])
result.write_text(json.dumps(rows, indent=1))
