from app.scanners.tls_scanner import scan_tls
from app.scanners.types import FetchResult, TlsInfo


def test_https_disabled_finding():
    fetch = FetchResult(
        requested_url="http://example.com",
        final_url="http://example.com/",
        scheme="http",
        host="example.com",
        tls=TlsInfo(enabled=False),
    )
    fps = {f.fingerprint for f in scan_tls(fetch)}
    assert "tls:https_disabled" in fps


def test_certificate_expiring():
    fetch = FetchResult(
        requested_url="https://example.com",
        final_url="https://example.com/",
        scheme="https",
        host="example.com",
        tls=TlsInfo(enabled=True, valid=True, expires_soon=True, days_until_expiry=10, issuer="Demo CA"),
    )
    finding = next(f for f in scan_tls(fetch) if f.fingerprint == "tls:certificate_expiring")
    assert finding.severity == "medium"
