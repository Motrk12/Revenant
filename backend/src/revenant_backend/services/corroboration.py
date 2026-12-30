"""When a model's verdict is enough to act on, and when it is only something to look at.

On 19 December 2026 one PC in normal use got 44 incidents in 38 minutes, every one from a single
network flow the model called a port scan. Reproduced with the model itself, they were a phone
announcing itself on the local network, the last packet of a connection that had already closed, a
connection nobody answered. The model learned what one probe of a scan looks like, and one probe
looks like that. What makes it a scan is the other probes. So a verdict about one flow, or about
the rhythm of writes on a disk, has to be backed by something the model does not see before the
server blocks an address, takes a PC off the network or stops a program:

* a network verdict by what the same address did in the last two minutes (``FlowWindow``);
* a behaviour verdict by what the files hold now (``files_confirm``).

Without that it becomes an alert, or, for a single knock on a single port, only a line in the
detection log that says it was dismissed. What the rules decide (network_rule.py,
encryption_rule.py) needs no backing.
"""

import ipaddress
import time
from collections import deque
from datetime import UTC, datetime, timedelta
from threading import Lock
from typing import NamedTuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from revenant_backend.models import Event, FileVersion
from revenant_backend.services import network_rule
from revenant_backend.services.encryption_rule import origin_by_name
from revenant_backend.services.network_rule import BURST_FLOWS, UDP, Flow
from revenant_backend.services.recovery import looks_encrypted

PORT_SCAN = "portscan"

# ---- network -----------------------------------------------------------------------------------
WINDOW_SECONDS = 120.0
# A port scan: one address knocked on this many different ports, each knock judged a scan.
SCANNED_PORTS = 5
# Any other attack: this many connections to one port, each judged the same attack.
REPEATS = 5
# From here on Windows numbers the ports of its own outgoing connections, so a packet that arrives
# there answers something this PC asked.
CLIENT_PORTS = 49152
# Where devices on a home network look for each other: DHCP, NetBIOS, UPnP, WS-Discovery, mDNS and
# LLMNR. They ask everybody, and most questions get no answer.
NEIGHBOUR_PORTS = frozenset({67, 68, 137, 138, 1900, 3702, 5353, 5355})


def says_nothing(flow: Flow, source_ip: str | None) -> bool:
    """Whether a flow is no basis for any verdict, so the model is not asked about it: the rest of
    a connection whose beginning was not seen, a device announcing itself, or an answer that came
    after the question was forgotten. The agent leaves most of these out; older ones do not.

    Nor is half a connection. In December 2026 an agent reported 50,537 TCP connections its PC had
    made in five days, web pages and a database among them, and not one packet that came back. What
    a scan, a flood or stolen data on its way out look like to the model is much sent and nothing
    received, so it found all three. This holds for the PC's own connections only: what somebody
    else sends counts whether this PC answers or not.

    What a PC sends to itself never crosses a network, and the model knows nothing else. Only the
    network rule judges it, by the number of connections."""
    if to_itself(source_ip):
        return True
    if flow.protocol != UDP:
        return not flow.begins or (source_ip is None and flow.one_sided)
    if flow.port in NEIGHBOUR_PORTS and flow.backward == 0:
        return True
    return source_ip is not None and flow.port >= CLIENT_PORTS


def to_itself(source_ip: str | None) -> bool:
    """Whether the agent says that the PC sent this to its own address."""
    try:
        return ipaddress.ip_address(source_ip or "").is_loopback
    except ValueError:
        return False


def attacker(source_ip: str | None) -> str | None:
    """`source_ip` if it can be the address of an attacker. None when this PC opened the connection
    itself, or for an address no single machine has."""
    try:
        address = ipaddress.ip_address(source_ip or "")
    except ValueError:
        return None
    nobody = (
        address.is_multicast or address.is_unspecified or address.is_loopback
        or address.is_reserved  # 255.255.255.255 too
    )
    return None if nobody else source_ip


class _Judged(NamedTuple):
    at: float
    protocol: int
    port: int
    verdict: str
    opened: bool  # a connection was made, not only asked for


class FlowWindow:
    """What each address lately did to each PC, as far as it was judged an attack.

    Kept in memory: it only has to outlive two minutes, and one process receives all reports.
    """

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._lock = Lock()
        self._judged: dict[tuple[int, str | None], deque[_Judged]] = {}
        self._ruled: dict[tuple[int, str], float] = {}
        self._swept = clock()

    def ruled(self, endpoint_id: int, source_ip: str) -> None:
        """The network rule recognised a flood or a scan from this address."""
        with self._lock:
            self._ruled[endpoint_id, source_ip] = self._clock()

    def level(
        self, endpoint_id: int, source_ip: str | None, flow: Flow, verdict: str, sure: bool = True
    ) -> str:
        """Remember this flow, which the model judged to be `verdict`, and say what all of them
        together allow: "respond", "alert" or "log". One the model was not `sure` about is judged
        by what is remembered, but does not count against later ones."""
        source = attacker(source_ip)
        this = _Judged(self._clock(), flow.protocol, flow.port, verdict, flow.opened)
        with self._lock:
            now = this.at
            self._sweep(now)
            seen = self._judged.setdefault((endpoint_id, source), deque(maxlen=2 * BURST_FLOWS))
            recent = [j for j in seen if now - j.at <= WINDOW_SECONDS] + [this]
            if sure:
                seen.append(this)
            ruled = source and now - self._ruled.get((endpoint_id, source), -1e9) <= WINDOW_SECONDS

        ports = {(j.protocol, j.port) for j in recent if j.verdict == PORT_SCAN}
        knocked = len(ports)
        if source is None:
            # This PC opened the connections. Whatever they are, no address is to be blocked for it.
            services = sum(port < network_rule.SERVICE_PORTS for _, port in ports)
            many = services >= network_rule.SCAN_PORTS
            return "alert" if verdict != PORT_SCAN or many else "log"
        here = [j for j in recent if (j.protocol, j.port) == (flow.protocol, flow.port)]
        # To the model a storm of short connections to one port is a "scan" too. A program that asks
        # a closed port again and again opens none.
        flood = sum(j.opened for j in here) >= BURST_FLOWS
        if ruled or flood or knocked >= SCANNED_PORTS:
            return "respond"
        if verdict == PORT_SCAN:
            return "alert" if knocked > 1 else "log"
        return "respond" if sum(j.verdict == verdict for j in here) >= REPEATS else "alert"

    def _sweep(self, now: float) -> None:
        if now - self._swept < WINDOW_SECONDS:
            return
        self._swept = now
        old = now - WINDOW_SECONDS
        self._judged = {k: j for k, j in self._judged.items() if j and j[-1].at >= old}
        self._ruled = {k: at for k, at in self._ruled.items() if at >= old}


# ---- files -------------------------------------------------------------------------------------
# The rule needs five files (settings.turned_files_to_respond). Together with the model two do; one
# can be a coincidence, such as a log that was just compressed.
HARMED_FILES = 2
# Attackers in a hurry encrypt only parts of each file. Then it does not look random as a whole, but
# clearly more so than before.
MORE_RANDOM = 0.25
# File names that promise a content the agent recognises, or plain text. Random bytes under such a
# name are a destroyed file, also when no earlier version of it is known.
TELLING_NAMES = (
    ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt", ".pdf", ".jpg", ".jpeg", ".png", ".gif",
    ".zip", ".txt", ".csv", ".rtf",
)


def files_confirm(session: Session, endpoint_id: int, seconds: float) -> bool:
    """Whether the files bear out that the writes of the last `seconds` were an attack.

    The behaviour model sees how much is written and how random it looks. Copying photos, a
    download, a video export, a build, `git gc` and a sync look like ransomware to it. They add
    files, or replace them with others that are intact.

    Where nothing says what the files hold now, the model is believed as before: an agent too old to
    measure it, or a vault that takes no copies at the moment. But new files alone harm nobody.
    """
    latest = session.scalar(select(func.max(Event.ts)).where(Event.endpoint_id == endpoint_id))
    if latest is None:
        return True
    events = session.scalars(
        select(Event)
        .where(
            Event.endpoint_id == endpoint_id, Event.type.in_(("file", "file_version")),
            Event.ts >= latest - timedelta(seconds=seconds),  # times by the PC's clock
        )
        .order_by(Event.id)
    ).all()
    versions = [e.payload for e in events if e.type == "file_version" and e.payload.get("path")]
    changes = [e.payload for e in events if e.type == "file" and e.payload.get("kind")]
    measured = [v for v in versions if v.get("high_entropy_ratio") is not None]
    if measured:
        gone = {str(c.get("path")) for c in changes if c["kind"] == "Deleted"}
        return len(_harmed(session, endpoint_id, measured, gone)) >= HARMED_FILES
    if versions or not changes:
        return True
    touched = {str(c[k]) for c in changes for k in ("path", "old_path") if c.get(k)}
    before = datetime.now(UTC) - timedelta(seconds=seconds)
    known = _versions(session, endpoint_id, touched, before=before)
    return len(known) >= HARMED_FILES


def _harmed(
    session: Session, endpoint_id: int, versions: list[dict], gone: set[str]
) -> set[str]:
    """The files that lost their content in `versions`, by the name they had."""
    def was(version: dict) -> str | None:
        previous = version.get("previous_path")
        return str(previous) if previous else None

    names = {str(v["path"]) for v in versions} | {n for v in versions if (n := was(v))}
    history = _versions(session, endpoint_id, names)
    harmed: set[str] = set()
    for version in versions:
        path, renamed_from = str(version["path"]), was(version)
        own = history.get(path, [])
        now = next((v for v in reversed(own) if v.sha256 == str(version.get("sha256"))), None)
        if now is None:
            continue
        earlier = [v for v in own if v.id < now.id and v.sha256 != now.sha256]
        earlier = earlier or [
            v for v in history.get(renamed_from or "", []) if v.id < now.id
        ]
        origin = origin_by_name(path)
        called = [n for n in (path, renamed_from, origin if origin in gone else None) if n]
        if now.replaces is not None or _worse(earlier[-1] if earlier else None, now, called):
            harmed.add(now.replaces or renamed_from or path)
    return harmed


def _worse(before, now, called: list[str]) -> bool:
    if now.format != "":
        return False  # intact, or from an agent that does not say
    if before is None or before.high_entropy_ratio is None:
        return looks_encrypted(now.high_entropy_ratio, now.format) and any(
            name.lower().endswith(TELLING_NAMES) for name in called
        )
    return bool(before.format) or (
        now.high_entropy_ratio - before.high_entropy_ratio >= MORE_RANDOM
    )


def _versions(
    session: Session, endpoint_id: int, paths: set[str], *, before: datetime | None = None
) -> dict[str, list]:
    """The backed-up versions of `paths`, oldest first, without loading whole rows."""
    found: dict[str, list] = {}
    todo = sorted(paths)
    for at in range(0, len(todo), 500):
        query = select(
            FileVersion.id, FileVersion.path, FileVersion.sha256, FileVersion.high_entropy_ratio,
            FileVersion.format, FileVersion.replaces,
        ).where(FileVersion.endpoint_id == endpoint_id, FileVersion.path.in_(todo[at:at + 500]))
        if before is not None:
            query = query.where(FileVersion.ts < before)
        for row in session.execute(query.order_by(FileVersion.id)):
            found.setdefault(row.path, []).append(row)
    return found
