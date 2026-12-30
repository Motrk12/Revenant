"""Backend application factory: wires the database, inference host, command signer, runtime,
agent-identity middleware, and the agent/dashboard/WebSocket routers into one FastAPI app."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Response, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from revenant_backend import db
from revenant_backend.config import Settings, get_settings
from revenant_backend.inference_host import InferenceHost
from revenant_backend.routers import agent, auth, closing, dashboard, enroll, monitor, ws
from revenant_backend.security.enrollment import EnrollmentCodes
from revenant_backend.security.mtls import AgentIdentityMiddleware
from revenant_backend.security.operator_auth import LoginThrottle, SessionStore
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services.caretaker import Caretaker
from revenant_backend.services.runtime import Runtime
from revenant_backend.services.static_scan import StaticScanner
from revenant_backend.vault_client import VaultClient


def _load_signer(settings: Settings) -> CommandSigner | None:
    """Load the Ed25519 command-signing key if present (the server's key); None until it exists."""
    if Path(settings.signing_key_path).exists():
        return CommandSigner.from_file(settings.signing_key_path)
    return None


def database_ok() -> bool:
    try:
        with db.session_scope() as session:
            session.execute(text("SELECT 1"))
    except Exception:
        return False
    return True


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    caretaker = Caretaker(app).start() if app.state.settings.run_caretaker else None
    try:
        yield
    finally:
        if caretaker is not None:
            caretaker.stop()


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    if settings.database_url:
        db.configure(settings.database_url)

    app = FastAPI(title="Revenant backend", version="0.1.0", lifespan=_lifespan)
    app.state.settings = settings
    app.state.runtime = Runtime()
    app.state.inference_host = InferenceHost(settings.artifacts_dir)
    app.state.signer = _load_signer(settings)
    app.state.sessions = SessionStore(settings.session_hours * 3600)
    app.state.login_throttle = LoginThrottle()
    app.state.enrollment_codes = EnrollmentCodes(ttl_seconds=settings.enroll_minutes * 60)
    app.state.vault = (
        VaultClient(settings.vault_url, settings.vault_backend_token, ca_path=settings.ca_cert_path)
        if settings.vault_url
        else None
    )
    # Scans executables the agent backs up with the static model (off when thrember is missing).
    app.state.static_scanner = StaticScanner()

    app.add_middleware(AgentIdentityMiddleware, settings=settings)
    app.include_router(agent.router)
    app.include_router(auth.router)
    app.include_router(enroll.router)
    app.include_router(dashboard.router)
    app.include_router(monitor.router)
    app.include_router(closing.router)
    app.include_router(ws.router)

    @app.get("/health")
    def health(response: Response) -> dict[str, str]:
        if database_ok():
            return {"service": "backend", "status": "ok", "database": "ok"}
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"service": "backend", "status": "degraded", "database": "unavailable"}

    # The agent program, zipped and free of secrets, so a new endpoint can download it from the
    # sign-in page instead of a USB stick. The secrets come separately, through enrollment.
    download = settings.agent_download_path
    if download is not None and Path(download).exists():
        @app.get("/download/revenant-agent.zip")
        def agent_download() -> FileResponse:
            return FileResponse(
                str(download), media_type="application/zip", filename="revenant-agent.zip"
            )

    # Serve the built operator dashboard at "/" when it exists, so the console is reachable by IP.
    # Mounted last so it never shadows the API or health routes.
    dist = Path(settings.dashboard_dist)
    if (dist / "index.html").exists():
        app.mount("/", ConsoleFiles(directory=str(dist), html=True), name="dashboard")

    return app


class ConsoleFiles(StaticFiles):
    """The built console. A browser that is told nothing keeps a page for hours without asking, and
    went on showing the console of before an update. So it has to ask each time. The files under
    ``assets`` have a name of their own for every content, so those it may keep."""

    def file_response(self, full_path, *args, **kwargs) -> Response:
        response = super().file_response(full_path, *args, **kwargs)
        kept = Path(full_path).parent.name == "assets"
        response.headers["Cache-Control"] = (
            "public, max-age=31536000, immutable" if kept else "no-cache"
        )
        return response


def __getattr__(name: str) -> FastAPI:
    """`app` is built when `uvicorn revenant_backend.main:app` asks for it. Building it loads the
    models, which every other program importing this module (the agent API builds its own app)
    would otherwise do for nothing."""
    if name == "app":
        globals()["app"] = built = create_app()  # once: the next look-up finds it here
        return built
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
