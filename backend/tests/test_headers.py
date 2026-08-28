from app.scanners.headers_scanner import scan_headers
from app.scanners.types import FetchResult


def _fetch(headers: dict, scheme="https") -> FetchResult:
    return FetchResult(
        requested_url="https://example.com",
        final_url="https://example.com/",
        scheme=scheme,
        host="example.com",
        status_code=200,
        headers=headers,
    )


def test_missing_csp_is_high():
    findings = scan_headers(_fetch({}))
    csp = next(f for f in findings if f.fingerprint == "header_missing:csp")
    assert csp.severity == "high"


def test_present_headers_create_no_missing_csp():
    findings = scan_headers(
        _fetch(
            {
                "content-security-policy": "default-src 'self'",
                "strict-transport-security": "max-age=31536000",
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY",
                "referrer-policy": "no-referrer",
                "permissions-policy": "camera=()",
            }
        )
    )
    fps = {f.fingerprint for f in findings}
    assert "header_missing:csp" not in fps
    assert "header_missing:hsts" not in fps


def test_hsts_not_required_on_http():
    findings = scan_headers(
        FetchResult(
            requested_url="http://example.com",
            final_url="http://example.com/",
            scheme="http",
            host="example.com",
            headers={},
        )
    )
    assert "header_missing:hsts" not in {f.fingerprint for f in findings}


def test_missing_header_not_blindly_critical():
    findings = scan_headers(_fetch({}))
    assert all(f.severity != "critical" for f in findings)
