"""Name the failed tests on the page of the run itself: the log can only be read when signed in.

    python .github/failures.py result.xml...
"""

import sys
from pathlib import Path
from xml.etree import ElementTree

lines = []
for name in sys.argv[1:]:
    if not Path(name).exists():
        continue
    for test in ElementTree.parse(name).iter("testcase"):
        for problem in [*test.findall("failure"), *test.findall("error")]:
            reason = (problem.get("message") or "").strip().splitlines() or [""]
            where = (problem.text or "").strip().splitlines()[-1:]
            lines.append(f"{test.get('classname')}::{test.get('name')}  {reason[0][:300]}  {where}")
if lines:
    text = "\n".join([f"{len(lines)} failed", *lines])[:60000]
    print("::error title=Failed tests::" + text.replace("%", "%25").replace("\n", "%0A"))
