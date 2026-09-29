"""Vault skeleton: only /health for now. The two-role store and restore path arrive in Prompt 5."""

from fastapi import FastAPI

app = FastAPI(title="Revenant vault", version="0.1.0")


@app.get("/health")
def health() -> dict[str, str]:
    return {"service": "vault", "status": "ok"}
