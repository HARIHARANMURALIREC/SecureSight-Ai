from app.scanners.cookie_scanner import parse_set_cookie_headers, scan_cookies
from app.scanners.types import FetchResult


def test_parses_flags_without_storing_values():
    cookies = parse_set_cookie_headers(["session=SUPERSECRET; Secure; HttpOnly; SameSite=Lax"])
    assert cookies[0].name == "session"
    assert cookies[0].secure is True
    assert cookies[0].httponly is True
    assert "SUPERSECRET" not in cookies[0].name
    assert not hasattr(cookies[0], "value")


def test_flags_missing_cookies():
    fetch = FetchResult(
        requested_url="https://example.com",
        final_url="https://example.com/",
        scheme="https",
        host="example.com",
        cookies=parse_set_cookie_headers(["pref=1"]),
    )
    fps = {f.fingerprint for f in scan_cookies(fetch)}
    assert "cookie:secure_missing" in fps
    assert "cookie:httponly_missing" in fps
    assert "cookie:samesite_missing" in fps
    for finding in scan_cookies(fetch):
        assert "pref=1" not in finding.evidence
