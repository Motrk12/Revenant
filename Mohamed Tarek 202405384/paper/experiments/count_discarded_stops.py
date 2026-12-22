"""Count the stop orders of the live attack series that was discarded because a computer game ran.

That series is not part of the results, but the paper quotes what it showed about attribution, so the
count is kept here:   python count_discarded_stops.py <experiment.db of that series>
It writes results/discarded_game.json.
"""
import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path

db = sys.argv[1]
c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
named = Counter()
for (args,) in c.execute("select args from commands where kind = 'terminate'"):
    a = json.loads(args) if args else {}
    named[a.get("image") or a.get("name") or "unknown"] += 1
out = {
    "note": "Live attack series of 18 December 2026, discarded and repeated because a computer game was running. "
            "Stop orders were verified and acknowledged by the agent in dry-run mode, never executed.",
    "stop_orders": sum(named.values()),
    "named_the_simulator": named.get("python.exe", 0),
    "named_another_program": sum(n for k, n in named.items() if k != "python.exe"),
    "by_program": dict(named),
}
path = Path(__file__).parent / "results" / "discarded_game.json"
path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
print(out)
