from types import SimpleNamespace

from app.models import User
from app.models.user import new_id
from tests.conftest import TestingSession, auth_header, client


def _patch_validation(monkeypatch):
    def validate(url):
        return url

    monkeypatch.setattr("app.services.bulk_import_service.validate_scan_target", validate)
    monkeypatch.setattr("app.services.website_service.validate_scan_target", validate)
    monkeypatch.setattr("app.services.scan_service.validate_scan_target", validate)


def test_bulk_import_csv_adds_websites(monkeypatch):
    _patch_validation(monkeypatch)
    headers = auth_header(email=f"bulk-csv-{new_id()[:8]}@example.com")
    csv_data = (
        "url,name,scan_frequency,notify_on_critical\n"
        "alpha.example,Alpha,15,false\n"
        "https://beta.example,Beta,daily,true\n"
    )
    response = client.post(
        "/api/websites/bulk-import",
        headers=headers,
        files={"file": ("sites.csv", csv_data.encode(), "text/csv")},
    )
    assert response.status_code == 200
    body = response.json()
    assert len(body["added"]) == 2
    assert body["added"][0]["monitoring_interval"] == 15
    assert body["added"][0]["notify_on_critical"] is False
    assert body["failed"] == []


def test_bulk_import_detects_existing_and_same_file_duplicates(monkeypatch):
    _patch_validation(monkeypatch)
    email = f"bulk-duplicates-{new_id()[:8]}@example.com"
    headers = auth_header(email=email)
    first = client.post(
        "/api/websites",
        headers=headers,
        json={"name": "Existing", "url": "https://existing.example", "monitoring_enabled": True},
    )
    assert first.status_code == 201

    response = client.post(
        "/api/websites/bulk-import",
        headers=headers,
        json={"urls": ["existing.example/", "new.example", "https://new.example/"]},
    )
    assert response.status_code == 200
    body = response.json()
    assert len(body["added"]) == 1
    assert len(body["skipped"]) == 2
    assert all(item["reason"] == "Duplicate website." for item in body["skipped"])


def test_bulk_import_reports_invalid_urls(monkeypatch):
    _patch_validation(monkeypatch)
    headers = auth_header(email=f"bulk-invalid-{new_id()[:8]}@example.com")
    response = client.post(
        "/api/websites/bulk-import",
        headers=headers,
        json={"urls": ["not a url", "", "https://valid.example"]},
    )
    assert response.status_code == 200
    body = response.json()
    assert len(body["added"]) == 1
    assert len(body["failed"]) == 2
    assert all(item["reason"] for item in body["failed"])


def test_bulk_import_enforces_website_limit(monkeypatch):
    _patch_validation(monkeypatch)
    monkeypatch.setattr(
        "app.services.bulk_import_service.get_settings",
        lambda: SimpleNamespace(max_bulk_import_rows=100, max_websites_per_user=1),
    )
    headers = auth_header(email=f"bulk-limit-{new_id()[:8]}@example.com")
    response = client.post(
        "/api/websites/bulk-import",
        headers=headers,
        json={"urls": ["one.example", "two.example"]},
    )
    assert response.status_code == 400
    body = response.json()["error"]
    assert body["code"] == "plan_limit"
    assert "monitor up to 1 sites" in body["message"]


def test_bulk_import_rejects_missing_url_column(monkeypatch):
    headers = auth_header(email=f"bulk-header-{new_id()[:8]}@example.com")
    response = client.post(
        "/api/websites/bulk-import",
        headers=headers,
        files={"file": ("sites.csv", b"name\nExample\n", "text/csv")},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "missing_url_column"
