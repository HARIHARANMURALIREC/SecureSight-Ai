from unittest.mock import MagicMock, patch

from app.scanners.cors_csp_scanner import scan_cors, scan_csp_quality
from app.scanners.ct_subdomains import _apex, _is_under_apex, discover_subdomains
from app.scanners.dns_email_scanner import scan_dns_email
from app.scanners.mixed_content_scanner import scan_mixed_content
from app.scanners.tech_fingerprint import detect_stack, scan_tech_fingerprint
from app.scanners.types import FetchResult
from app.core.exceptions import AppError


def _fetch(**kwargs) -> FetchResult:
    base = dict(
        requested_url="https://example.com",
        final_url="https://example.com/",
        scheme="https",
        host="example.com",
        status_code=200,
        headers={},
        body_snippet="",
    )
    base.update(kwargs)
    return FetchResult(**base)


def test_csp_wildcard_and_unsafe_eval():
    findings = scan_csp_quality(
        _fetch(headers={"content-security-policy": "default-src *; script-src 'unsafe-eval' https://cdn.example"})
    )
    fps = {f.fingerprint for f in findings}
    assert "header_weak:csp_wildcard" in fps
    assert "header_weak:csp_unsafe_eval" in fps


def test_cors_star_origin():
    findings = scan_cors(_fetch(headers={"access-control-allow-origin": "*"}))
    assert any(f.fingerprint == "cors:allow_any_origin" for f in findings)


def test_mixed_content_on_https():
    body = '<html><script src="http://cdn.example/app.js"></script><img src="https://ok.example/a.png"></html>'
    findings = scan_mixed_content(_fetch(body_snippet=body))
    assert any(f.fingerprint == "mixed_content:http_assets" for f in findings)


def test_mixed_content_skipped_on_http():
    findings = scan_mixed_content(
        _fetch(
            requested_url="http://example.com",
            final_url="http://example.com/",
            scheme="http",
            body_snippet='<script src="http://cdn.example/app.js"></script>',
        )
    )
    assert findings == []


def test_tech_fingerprint_wordpress():
    fetch = _fetch(body_snippet='<link href="/wp-content/themes/x/style.css">')
    assert "wordpress" in detect_stack(fetch)
    findings = scan_tech_fingerprint(fetch)
    assert any(f.category == "tech_stack" for f in findings)


def test_dns_email_skips_local():
    assert scan_dns_email("demo.local") == []
    assert scan_dns_email("localhost") == []


@patch("app.scanners.dns_email_scanner._txt_records")
def test_dns_email_missing_spf_dmarc(mock_txt):
    def side_effect(name: str):
        return []

    mock_txt.side_effect = side_effect
    findings = scan_dns_email("example.com")
    fps = {f.fingerprint for f in findings}
    assert "dns:spf_missing" in fps
    assert "dns:dmarc_missing" in fps


def test_ct_apex_helpers():
    assert _apex("https://www.Example.com/path") == "example.com"
    assert _is_under_apex("api.example.com", "example.com")
    assert not _is_under_apex("evil.com", "example.com")


@patch("app.scanners.ct_subdomains.httpx.Client")
@patch("app.scanners.ct_subdomains.resolve_and_validate_host")
def test_discover_subdomains_parses_crt(mock_resolve, mock_client):
    mock_resolve.return_value = None
    response = MagicMock()
    response.status_code = 200
    response.json.return_value = [
        {"name_value": "www.example.com\napi.example.com"},
        {"name_value": "*.cdn.example.com"},
    ]
    instance = MagicMock()
    instance.__enter__.return_value = instance
    instance.get.return_value = response
    mock_client.return_value = instance

    rows = discover_subdomains("example.com")
    hosts = {r["hostname"] for r in rows}
    assert "www.example.com" in hosts
    assert "api.example.com" in hosts
    assert "cdn.example.com" in hosts
    assert all(r["scannable"] for r in rows)


def test_discover_subdomains_rejects_local():
    try:
        discover_subdomains("demo.local")
        assert False, "expected AppError"
    except AppError as exc:
        assert exc.code == "blocked_target"
