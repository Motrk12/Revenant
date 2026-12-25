"""The encryption rule: files whose ordinary content has just turned random-looking.

Encrypting a document replaces readable content with bytes that look random. The agent measures how
random every version it backs up looks, so the server can compare a file with its version before
that. One such change is not evidence; several files on one PC within half a minute is.

Office documents, PDFs, photos and archives are compressed and look random to begin with. For them
the rule looks at the format: the new version no longer starts like any known kind of file.

What the rule counts as *turned* (``FileVersion.replaces`` names the file that lost its content):

* a file rewritten in place, whether or not it is renamed afterwards;
* a new file beside the original (``a.docx`` -> ``a.docx.locked``), once the original is gone.

A new photo, download or archive has no earlier version, and a document that is saved again keeps
its format, so neither counts, however much random-looking data is written. Neither does the copy
of a file that was there all along (services/first_backup.py). And every file that counts has an
intact version in the vault, so whatever the rule reacts to can also be restored.

It complements the behaviour model, which judges the shape of 30 s of writes and needs most of that
time. It does not see an attacker slow enough to stay under the threshold, one that changes only
part of each file, or a file the agent never backed up; and compressing documents in place looks
the same to it.
"""

from collections.abc import Iterable
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from revenant_backend.models import Event, FileVersion
from revenant_backend.services.recovery import HIGH_ENTROPY_VERSION, looks_encrypted

MODEL_KIND = "rule"
# Content counts as ordinary while fewer than half of its blocks look random.
ORDINARY = 0.5


def origin_by_name(path: str) -> str:
    """``C:/docs/a.txt.locked`` -> ``C:/docs/a.txt``; a name without an extension is unchanged."""
    cut = path.rfind(".")
    return path[:cut] if cut > max(path.rfind("/"), path.rfind("\\")) + 1 else path


class _Versions:
    """The newest known version of a path, this batch's own versions included."""

    def __init__(self, session: Session, endpoint_id: int):
        self._session, self._endpoint_id = session, endpoint_id
        self._seen: dict[str, FileVersion | None] = {}

    def newest(self, path: str) -> FileVersion | None:
        if path not in self._seen:
            self._seen[path] = self._session.scalar(
                select(FileVersion)
                .where(FileVersion.endpoint_id == self._endpoint_id, FileVersion.path == path)
                .order_by(FileVersion.id.desc())
                .limit(1)
            )
        return self._seen[path]

    def add(self, version: FileVersion) -> None:
        self._seen[version.path] = version


def _lost(before: FileVersion | None, now: FileVersion) -> bool:
    """Whether `before` had content that the random-looking version `now` no longer has."""
    if before is None or before.high_entropy_ratio is None:
        return False
    return before.high_entropy_ratio < ORDINARY or (bool(before.format) and now.format == "")


def record_versions(
    session: Session, endpoint_id: int, events: list[Event], since: datetime
) -> int:
    """Store the batch's file versions and mark those that replaced ordinary content with
    random-looking content. Returns how many versions were newly marked.

    Call it before the batch's versions are in the session: each is compared with the one before it.
    """
    known = _Versions(session, endpoint_id)
    marked = 0
    unexplained: list[FileVersion] = []  # random-looking, under a name never seen before
    for event in events:
        if event.type != "file_version":
            continue
        path, sha256 = event.payload.get("path"), event.payload.get("sha256")
        if not path or not sha256:
            continue
        path = str(path)
        previous_path = event.payload.get("previous_path")
        ratio, kind = event.payload.get("high_entropy_ratio"), event.payload.get("format")
        version = FileVersion(
            endpoint_id=endpoint_id,
            path=path,
            sha256=str(sha256),
            size_bytes=int(event.payload.get("size_bytes", 0) or 0),
            high_entropy_ratio=float(ratio) if ratio is not None else None,
            format=str(kind)[:16] if kind is not None else None,
        )
        if (version.high_entropy_ratio or 0.0) >= HIGH_ENTROPY_VERSION:
            before = known.newest(path)
            if before is not None and before.first_backup and before.sha256 == version.sha256:
                before = None  # the first backup came across this new file a moment earlier
            renamed = known.newest(str(previous_path)) if previous_path else None
            if before is None or (_lost(renamed, version) and not _lost(before, version)):
                before = renamed or before
            if _lost(before, version):
                version.replaces = before.path
            elif before is not None:
                version.replaces = before.replaces  # encrypted again, or only renamed since
            if version.replaces is not None:
                marked += 1
            elif before is None or before.path != path:
                unexplained.append(version)
        session.add(version)
        known.add(version)
    session.flush()

    # A copy encrypted beside the original. The copy and the deletion can arrive in either order and
    # in different batches, so whichever comes second completes the pair.
    def pair(versions: list[FileVersion], deletions: set[str]) -> int:
        found = 0
        for version in versions:
            origin = origin_by_name(version.path)
            if (
                version.replaces is None and origin in deletions
                and _lost(known.newest(origin), version)
            ):
                version.replaces = origin
                found += 1
        return found

    if unexplained:
        marked += pair(unexplained, _deleted(_file_events_since(session, endpoint_id, since)))
    if gone := _deleted(events):
        marked += pair(_random_since(session, endpoint_id, since), gone)
    session.flush()
    return marked


def _deleted(events: Iterable[Event]) -> set[str]:
    return {
        str(e.payload["path"]) for e in events
        if e.type == "file" and e.payload.get("kind") == "Deleted" and e.payload.get("path")
    }


def _file_events_since(
    session: Session, endpoint_id: int, since: datetime
) -> Iterable[Event]:
    return session.scalars(
        select(Event).where(
            Event.endpoint_id == endpoint_id, Event.type == "file", Event.ts >= since
        )
    )


def _random_since(session: Session, endpoint_id: int, since: datetime) -> list[FileVersion]:
    return list(
        session.scalars(
            select(FileVersion)
            .where(
                FileVersion.endpoint_id == endpoint_id,
                FileVersion.ts >= since,
                FileVersion.high_entropy_ratio >= HIGH_ENTROPY_VERSION,
                FileVersion.first_backup.is_(False),
            )
            .order_by(FileVersion.id)
        )
    )


def turned_since(
    session: Session, endpoint_id: int, since: datetime
) -> tuple[list[str], list[str], frozenset[str]]:
    """What turned since `since`: the files that lost their content (oldest first), the encrypted
    copies left under other names, and the hashes of every random-looking version."""
    versions = _random_since(session, endpoint_id, since)
    turned = [v for v in versions if v.replaces is not None]
    files = list(dict.fromkeys(v.replaces for v in turned))
    copies = list(dict.fromkeys(v.path for v in turned if v.path not in files))
    return files, copies, frozenset(
        v.sha256 for v in versions
        if v.replaces is not None or looks_encrypted(v.high_entropy_ratio, v.format)
    )


def detection() -> dict:
    """The rule's verdict, in the shape the models' verdicts have. The score is not a probability:
    the condition is either met or not."""
    return {
        "model_kind": MODEL_KIND, "verdict": "ransomware", "score": 1.0, "confidence": 1.0,
        "technique": "T1486",  # Data Encrypted for Impact
    }
