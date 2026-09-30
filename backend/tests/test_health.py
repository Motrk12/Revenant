from revenant_backend import main


def test_health_ok_with_database(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"service": "backend", "status": "ok", "database": "ok"}


def test_health_503_when_database_unavailable(client, monkeypatch):
    monkeypatch.setattr(main, "database_ok", lambda: False)
    response = client.get("/health")
    assert response.status_code == 503
    assert response.json()["database"] == "unavailable"
