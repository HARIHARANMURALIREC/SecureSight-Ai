import pytest

from app.core.config import get_settings
from app.core.exceptions import AppError
from app.scanners.ssrf import SsrfError, normalize_url, validate_scan_target


def test_normalize_adds_https():
    assert normalize_url("example.com").startswith("https://")


def test_rejects_credentials_in_url():
    with pytest.raises(AppError):
        validate_scan_target("https://user:pass@example.com")


def test_allows_localhost_in_development(monkeypatch):
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DEMO_MODE", "true")
    get_settings.cache_clear()
    assert validate_scan_target("http://localhost:8080/admin").startswith("http://localhost")
    assert validate_scan_target("http://127.0.0.1:8080/") == "http://127.0.0.1:8080/"
    get_settings.cache_clear()


def test_blocks_localhost_in_production(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DEMO_MODE", "false")
    get_settings.cache_clear()
    with pytest.raises(SsrfError):
        validate_scan_target("http://localhost/admin")
    with pytest.raises(SsrfError):
        validate_scan_target("http://127.0.0.1/")
    get_settings.cache_clear()


def test_blocks_private_ip():
    with pytest.raises(SsrfError):
        validate_scan_target("http://10.0.0.8/")


def test_blocks_link_local_metadata():
    with pytest.raises(SsrfError):
        validate_scan_target("http://169.254.169.254/latest/meta-data")


def test_blocks_internal_hostname():
    with pytest.raises(SsrfError):
        validate_scan_target("http://foo.internal")


def test_allows_public_host_resolved_through_nat64(monkeypatch):
    monkeypatch.setattr(
        "app.scanners.ssrf.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (10, 1, 6, "", ("64:ff9b::d8c6:4f43", 0, 0, 0)),
        ],
    )
    assert validate_scan_target("https://public.example.test/") == "https://public.example.test/"
