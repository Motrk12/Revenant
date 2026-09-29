from fastapi.testclient import TestClient

from revenant_vault.main import app


def test_health():
    response = TestClient(app).get("/health")
    assert response.status_code == 200
    assert response.json() == {"service": "vault", "status": "ok"}
