"""Backend skeleton: only /health for now. API, control unit and inference arrive in later phases."""

import os

import psycopg
from fastapi import FastAPI, Response, status

app = FastAPI(title="Revenant backend", version="0.1.0")


def database_ok() -> bool:
    url = os.environ.get("DATABASE_URL")
    if not url:
        return False
    try:
        with psycopg.connect(url, connect_timeout=2) as conn:
            conn.execute("SELECT 1")
    except psycopg.Error:
        return False
    return True


@app.get("/health")
def health(response: Response) -> dict[str, str]:
    if database_ok():
        return {"service": "backend", "status": "ok", "database": "ok"}
    response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return {"service": "backend", "status": "degraded", "database": "unavailable"}
