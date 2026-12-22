"""Recount the late-detection runs made before the fix of the "two clocks" fault (F10 in the paper).

Those runs were superseded by results/late_model.json, but the paper quotes what they showed, so the
count is kept:   python count_late_before_fix.py <experiment.db of that run>
A restore counts as "to the encrypted copy" when the version it chose was itself reported as random-looking:
at least 90% high-entropy blocks and no known format, the server's own test for the attacker's output.
It writes results/late_model_before_fix.json.
"""
import json
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

db = sys.argv[1]
c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
c.row_factory = sqlite3.Row
cols = lambda t: {r[1] for r in c.execute(f"pragma table_info({t})")}
inc_cols = cols("incidents")
endpoint_of = "i.endpoint_id" if "endpoint_id" in inc_cols else "NULL"
rows = c.execute(f"""
    select e.hostname as host, rf.path as path, rf.clean_sha256 as chosen, rf.status as status,
           (select max(fv.high_entropy_ratio >= 0.9 and (fv.format is null or fv.format = ''))
              from file_versions fv where fv.sha256 = rf.clean_sha256) as encrypted
      from recovery_files rf
      join recovery_jobs j on j.id = rf.job_id
      join incidents i on i.id = j.incident_id
      left join endpoints e on e.id = {endpoint_of}
""").fetchall()
runs = defaultdict(lambda: {"listed": 0, "to_encrypted_copy": 0, "restored_clean": 0})
for r in rows:
    run = runs[r["host"] or "unknown"]
    run["listed"] += 1
    if r["encrypted"]:
        run["to_encrypted_copy"] += 1
    elif r["status"] in ("restored", "verified", "done"):
        run["restored_clean"] += 1
out = {"note": "Late-detection runs (rule off, one file per second) before the fix; superseded by late_model.json.",
       "statuses": sorted({r["status"] for r in rows}), "runs": dict(sorted(runs.items()))}
path = Path(__file__).parent / "results" / "late_model_before_fix.json"
path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
print(json.dumps(out, indent=1))
