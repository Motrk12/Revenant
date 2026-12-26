"""Vault service: an append-only version store with two roles.

- **agent** key (the PC): may only ``POST /v1/versions`` to push a new version, and only of its own
  files (``access.py``). Every read, list and delete route rejects it with 403 — the PC can write to
  the vault but can never list, read or delete what is in it.
- **backend** token (the management server): may list, read (for restore) and delete versions, and
  says which PCs' keys count.

Tokens are supplied in the ``Authorization: Bearer <token>`` header.
"""

import base64
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from revenant_vault.access import Access, may_push, same
from revenant_vault.config import Settings, get_settings
from revenant_vault.store import IntegrityError, StorageFull, Version, VersionStore


class PushIn(BaseModel):
    endpoint_id: int
    path: str
    sha256: str
    content_base64: str


class AccessIn(BaseModel):
    shared_key: bool
    generations: dict[str, int]


class VersionOut(BaseModel):
    id: int
    endpoint_id: int
    path: str
    version: int
    sha256: str
    size: int
    ts: str

    @classmethod
    def of(cls, v: Version) -> "VersionOut":
        return cls(id=v.id, endpoint_id=v.endpoint_id, path=v.path, version=v.version,
                   sha256=v.sha256, size=v.size, ts=v.ts)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    app = FastAPI(title="Revenant vault", version="0.1.0")
    app.state.settings = settings
    app.state.store = VersionStore(
        settings.data_dir, min_free_bytes=settings.min_free_mb * 2**20
    )

    @app.exception_handler(StorageFull)
    def storage_full(_request: Request, exc: StorageFull) -> JSONResponse:
        # The agent keeps the file on its list and tries again later.
        return JSONResponse({"detail": str(exc)}, status.HTTP_507_INSUFFICIENT_STORAGE)

    def _token(authorization: str | None) -> str:
        if authorization and authorization.lower().startswith("bearer "):
            return authorization[7:]
        return ""

    def require_push(endpoint_id: int, authorization: str | None = Header(default=None)) -> None:
        if not may_push(
            _token(authorization), endpoint_id, app.state.store.access,
            agent_token=settings.agent_token, backend_token=settings.backend_token,
        ):
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED, "this key does not add versions for that PC"
            )

    def require_backend(authorization: str | None = Header(default=None)) -> None:
        if same(_token(authorization), settings.backend_token):
            return
        # An agent token reaching a read/delete route is an explicit role violation.
        raise HTTPException(status.HTTP_403_FORBIDDEN, "backend role required")

    def store() -> VersionStore:
        return app.state.store

    @app.get("/health")
    def health(s: VersionStore = Depends(store)) -> dict[str, str]:
        return {"service": "vault", "status": "ok", "vault_id": s.vault_id}

    @app.post("/v1/versions", response_model=VersionOut)
    def push(
        body: PushIn, s: VersionStore = Depends(store),
        authorization: str | None = Header(default=None),
    ) -> VersionOut:
        require_push(body.endpoint_id, authorization)
        try:
            data = base64.b64decode(body.content_base64)
            version = s.push(body.endpoint_id, body.path, data, body.sha256)
        except IntegrityError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        return VersionOut.of(version)

    @app.post(
        "/v1/versions/stream", response_model=VersionOut, dependencies=[Depends(require_push)]
    )
    async def push_stream(
        request: Request, endpoint_id: int, path: str, sha256: str, can_wait: bool = False,
        s: VersionStore = Depends(store),
    ) -> VersionOut:
        """Push a version as the raw request body, written to disk as it arrives.

        What the agent uses: neither side ever holds the whole file in memory, unlike the base64
        JSON route above (kept for small pushes and the test harness). Same rules: the agent role
        may only add a version, and the bytes must hash to the claimed SHA-256 or nothing is kept.
        ``can_wait`` marks a PC's first backup, which must not take the last of the disk.
        """
        length = request.headers.get("content-length", "")
        incoming = s.begin(int(length) if length.isdigit() else 0, can_wait=can_wait)
        try:
            async for chunk in request.stream():
                incoming.write(chunk)
            # Flushing to disk takes a while, and other PCs are sending at the same time.
            version = await run_in_threadpool(incoming.commit, endpoint_id, path, sha256)
        except IntegrityError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        except BaseException:
            incoming.discard()
            raise
        return VersionOut.of(version)

    @app.get(
        "/v1/versions", response_model=list[VersionOut], dependencies=[Depends(require_backend)]
    )
    def list_versions(
        endpoint_id: int, path: str, s: VersionStore = Depends(store)
    ) -> list[VersionOut]:
        return [VersionOut.of(v) for v in s.list_versions(endpoint_id, path)]

    def verified(version_id: int, s: VersionStore = Depends(store)) -> tuple[Version, Path]:
        try:
            return s.open_verified(version_id)
        except KeyError as exc:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "version not found") from exc
        except IntegrityError as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc

    @app.get("/v1/versions/{version_id}/content", dependencies=[Depends(require_backend)])
    def read_content(found: tuple[Version, Path] = Depends(verified)) -> Response:
        version, blob = found
        return FileResponse(
            blob, media_type="application/octet-stream",
            headers={"X-Sha256": version.sha256, "X-Version": str(version.version)},
        )

    @app.get(
        "/v1/versions/{version_id}/check", response_model=VersionOut,
        dependencies=[Depends(require_backend)],
    )
    def check(found: tuple[Version, Path] = Depends(verified)) -> VersionOut:
        """Re-verify a stored version without sending it: 409 when its bytes went bad."""
        return VersionOut.of(found[0])

    @app.delete("/v1/versions/{version_id}", dependencies=[Depends(require_backend)])
    def delete(version_id: int, s: VersionStore = Depends(store)) -> dict[str, bool]:
        return {"deleted": s.delete(version_id)}

    @app.put("/v1/access", status_code=status.HTTP_204_NO_CONTENT,
             dependencies=[Depends(require_backend)])
    def set_access(body: AccessIn, s: VersionStore = Depends(store)) -> None:
        s.set_access(Access(shared_key=body.shared_key, generations=body.generations))

    @app.get("/v1/stats", dependencies=[Depends(require_backend)])
    def stats(s: VersionStore = Depends(store)) -> dict[str, int]:
        return s.stats()

    return app


def _module_app() -> FastAPI:
    """App for `uvicorn revenant_vault.main:app` in the container. Falls back to a health-only app
    if the data dir is not mounted yet, so the container can still start and report readiness."""
    try:
        return create_app()
    except OSError:  # pragma: no cover - data dir not mounted
        fallback = FastAPI(title="Revenant vault", version="0.1.0")

        @fallback.get("/health")
        def health() -> dict[str, str]:
            return {"service": "vault", "status": "starting"}

        return fallback


def __getattr__(name: str) -> FastAPI:
    """`app` is built when the server asks for it, not when something imports this module: building
    it creates the data folder."""
    if name == "app":
        globals()["app"] = built = _module_app()  # once: the next look-up finds it here
        return built
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
