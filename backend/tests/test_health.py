from fastapi.testclient import TestClient

from revenant_backend import main

client = TestClient(main.app)


def test_health_ok_when_database_reachable(monkeypatch):
    monkeypatch.setattr(main, "database_ok", lambda: True)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"service": "backend", "status": "ok", "database": "ok"}


def test_health_503_when_database_unreachable(monkeypatch):
    monkeypatch.setattr(main, "database_ok", lambda: False)
    response = client.get("/health")
    assert response.status_code == 503
    assert response.json()["database"] == "unavailable"


def test_database_ok_false_without_url(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert main.database_ok() is False
