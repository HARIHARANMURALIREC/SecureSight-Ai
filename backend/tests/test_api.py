from tests.conftest import auth_header, client


def test_health():
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


def test_quick_scan_requires_auth():
    res = client.post("/api/scans/quick", json={"url": "https://example.com"})
    assert res.status_code == 401


def test_demo_simulate_requires_auth():
    assert client.post("/api/demo/simulate-change", json={}).status_code == 401
