from tests.conftest import client


def test_register_login_me():
    res = client.post(
        "/api/auth/register",
        json={"name": "Hari", "email": "hari@example.com", "password": "Password123"},
    )
    assert res.status_code == 201
    token = res.json()["access_token"]
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == "hari@example.com"
    assert "password" not in me.json()
    assert "password_hash" not in me.json()


def test_duplicate_email():
    payload = {"name": "Ada", "email": "dup@example.com", "password": "Password123"}
    assert client.post("/api/auth/register", json=payload).status_code == 201
    res = client.post("/api/auth/register", json=payload)
    assert res.status_code == 409


def test_login_invalid():
    res = client.post("/api/auth/login", json={"email": "none@example.com", "password": "Password123"})
    assert res.status_code == 401


def test_me_requires_auth():
    assert client.get("/api/auth/me").status_code == 401
