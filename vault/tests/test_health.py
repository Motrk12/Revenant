def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "service": "vault", "status": "ok", "vault_id": client.app.state.store.vault_id
    }
