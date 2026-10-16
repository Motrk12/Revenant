"""Backend settings, loaded from environment (or an .env file) via pydantic-settings."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CERTS = REPO_ROOT / "infra" / "certs"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="REVENANT_", env_file=".env", extra="ignore")

    # Database. Empty in unit tests, which build their own SQLite engine.
    database_url: str = ""

    # Vault connection (backend restore role). Empty disables auto-recovery.
    vault_url: str = ""
    vault_backend_token: str = ""

    # ONNX model artifacts produced by the ml package; the inference host loads them if present.
    artifacts_dir: Path = REPO_ROOT / "ml" / "artifacts"

    # Built operator dashboard. When present, the backend serves it at "/" so the console opens by
    # typing the laptop's IP in a browser (http://<laptop-ip>:8000/). Missing in dev, where the Vite
    # dev server serves it and proxies the API.
    dashboard_dist: Path = REPO_ROOT / "dashboard" / "dist"

    # PKI. The backend signs commands with this Ed25519 private key; the agent verifies with the
    # matching public key. mTLS material is the backend server cert/key and the CA that agent client
    # certs are checked against.
    signing_key_path: Path = DEFAULT_CERTS / "signing" / "command-signing.key"
    tls_cert_path: Path = DEFAULT_CERTS / "backend" / "backend.crt"
    tls_key_path: Path = DEFAULT_CERTS / "backend" / "backend.key"
    ca_cert_path: Path = DEFAULT_CERTS / "ca" / "ca.crt"

    # Detection thresholds the control unit acts on: below alert -> log only; alert..respond ->
    # raise an alert and mark the endpoint suspicious; at/above respond -> open an incident and
    # respond (autonomously, or gated on approval in manual mode).
    alert_threshold: float = 0.5
    respond_threshold: float = 0.85

    # How far back a detection's evidence reaches: the behaviour model judges the last 30 s, and
    # the agent sends it once per 5-s batch. A respond-level detection within this long of an
    # incident on the same endpoint joins it, and only vault versions older than the incident's
    # window are clean.
    evidence_window_seconds: float = 35.0

    # Guardrails. Critical Windows processes are never auto-terminated (quarantined instead).
    # A rate limit caps how many commands one endpoint can be issued within a rolling window, so a
    # storm of detections cannot issue thousands of commands.
    critical_processes: frozenset[str] = frozenset(
        {
            "system",
            "smss.exe",
            "csrss.exe",
            "wininit.exe",
            "winlogon.exe",
            "services.exe",
            "lsass.exe",
            "svchost.exe",
            "explorer.exe",
        }
    )
    rate_limit_max_commands: int = 25
    rate_limit_window_seconds: int = 60

    # Agent long-poll for commands: seconds to hold a request open when the queue is empty.
    command_poll_seconds: float = 25.0

    # Dashboard (operator) auth. When set, dashboard routes require this token in X-Operator-Token.
    # Left empty for local dev; a real session login belongs to the dashboard deployment.
    operator_token: str = ""

    # Incident assistant (optional, off by default). Explains an incident in plain English for a
    # non-technical reader, using a local model through Ollama so nothing ever leaves the laptop.
    # The assistant can only ever produce text: it has no tools, and its output never gates a
    # decision. See services/assistant.py for the rules that are not optional.
    llm_enabled: bool = False
    llm_url: str = "http://localhost:11434"
    llm_model: str = "llama3.1:8b"
    llm_timeout_seconds: float = 60.0

    # Local dev only: when TLS is terminated elsewhere (or off), trust this header for the agent's
    # client-cert common name. MUST be false in deployment, where the CN comes from the verified
    # peer certificate. See security/mtls.py.
    dev_trust_cn_header: bool = False


@lru_cache
def get_settings() -> Settings:
    return Settings()
