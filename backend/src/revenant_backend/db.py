"""SQLAlchemy engine, session factory and declarative base.

The engine is built lazily from settings.database_url so unit tests can install their own (a SQLite
file) before anything connects. Production uses PostgreSQL.
"""

from collections.abc import Iterator

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from revenant_backend.config import get_settings


class Base(DeclarativeBase):
    pass


_engine: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None


def configure(database_url: str, **engine_kwargs) -> Engine:
    """(Re)build the global engine and session factory. Returns the engine."""
    global _engine, _SessionLocal
    if database_url.startswith("sqlite"):
        engine_kwargs.setdefault("connect_args", {"check_same_thread": False})
    _engine = create_engine(database_url, pool_pre_ping=True, **engine_kwargs)
    if database_url.startswith("sqlite"):
        event.listen(_engine, "connect", _tune_sqlite)
    _SessionLocal = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
    return _engine


def _tune_sqlite(connection, _record) -> None:
    """Let readers and one writer work at the same time (write-ahead logging).

    Ingesting an attack writes the content of every restore in one transaction. With SQLite's
    default journal, a transaction that large locks out every reader, the agent's commands long-poll
    included, until they fail with "database is locked".
    """
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA busy_timeout=30000")


def _ensure_configured() -> None:
    if _SessionLocal is None:
        url = get_settings().database_url
        if not url:
            raise RuntimeError("database is not configured (set REVENANT_DATABASE_URL)")
        configure(url)


def get_engine() -> Engine:
    _ensure_configured()
    assert _engine is not None
    return _engine


def session_scope() -> Session:
    _ensure_configured()
    assert _SessionLocal is not None
    return _SessionLocal()


def get_session() -> Iterator[Session]:
    """FastAPI dependency: a session per request, committed on success, rolled back on error."""
    session = session_scope()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
