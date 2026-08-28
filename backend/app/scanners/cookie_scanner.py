"""Inspect Set-Cookie metadata only. Cookie values are never stored."""

from __future__ import annotations

import re
from typing import Optional

from app.scanners.types import CookieMeta, FetchResult, Finding

_NAME_RE = re.compile(r"^([^=]+)=?")


def parse_set_cookie_headers(raw_headers: list[str]) -> list[CookieMeta]:
    cookies: list[CookieMeta] = []
    for header in raw_headers:
        if not header:
            continue
        parts = [p.strip() for p in header.split(";")]
        if not parts:
            continue
        name_match = _NAME_RE.match(parts[0])
        name = (name_match.group(1) if name_match else "unknown").strip()
        flags = {p.lower() for p in parts[1:]}
        samesite: Optional[str] = None
        for part in parts[1:]:
            if part.lower().startswith("samesite="):
                samesite = part.split("=", 1)[1].strip()
        cookies.append(
            CookieMeta(
                name=name[:80],
                secure="secure" in flags,
                httponly="httponly" in flags,
                samesite=samesite,
            )
        )
    return cookies


def scan_cookies(fetch: FetchResult) -> list[Finding]:
    findings: list[Finding] = []
    https = (fetch.scheme or "").lower() == "https" or fetch.final_url.lower().startswith("https://")
    if not fetch.cookies:
        return findings

    missing_secure = [c.name for c in fetch.cookies if https and not c.secure]
    missing_httponly = [c.name for c in fetch.cookies if not c.httponly]
    missing_samesite = [c.name for c in fetch.cookies if not c.samesite]
    none_samesite = [c.name for c in fetch.cookies if (c.samesite or "").lower() == "none" and not c.secure]

    if missing_secure:
        findings.append(
            Finding(
                title="Cookies missing the Secure flag",
                category="cookies",
                severity="medium",
                description="One or more cookies can be sent over unencrypted HTTP because the Secure attribute is missing.",
                evidence=f"Cookies without Secure: {', '.join(missing_secure[:8])}",
                recommendation="Set the Secure attribute on all cookies that are used on HTTPS sites.",
                impact="Session or preference cookies may be intercepted on insecure networks.",
                fingerprint="cookie:secure_missing",
                affected_component="Set-Cookie",
            )
        )
    if missing_httponly:
        findings.append(
            Finding(
                title="Cookies missing the HttpOnly flag",
                category="cookies",
                severity="medium",
                description="Cookies without HttpOnly are readable from JavaScript, which increases the impact of XSS.",
                evidence=f"Cookies without HttpOnly: {', '.join(missing_httponly[:8])}",
                recommendation="Set HttpOnly on cookies that are not required by client-side scripts, especially session cookies.",
                impact="A successful XSS payload could steal cookie contents from the browser.",
                fingerprint="cookie:httponly_missing",
                affected_component="Set-Cookie",
            )
        )
    if missing_samesite:
        findings.append(
            Finding(
                title="Cookies missing SameSite",
                category="cookies",
                severity="low",
                description="Cookies without SameSite may be included in cross-site requests depending on browser defaults.",
                evidence=f"Cookies without SameSite: {', '.join(missing_samesite[:8])}",
                recommendation="Set SameSite=Lax or SameSite=Strict unless a documented cross-site flow requires None (with Secure).",
                impact="Increases risk of cross-site request forgery for cookie-authenticated actions.",
                fingerprint="cookie:samesite_missing",
                affected_component="Set-Cookie",
            )
        )
    if none_samesite:
        findings.append(
            Finding(
                title="SameSite=None without Secure",
                category="cookies",
                severity="medium",
                description="SameSite=None cookies must also be marked Secure. Modern browsers will reject or restrict them otherwise.",
                evidence=f"Cookies with SameSite=None and no Secure: {', '.join(none_samesite[:8])}",
                recommendation="Add the Secure attribute whenever SameSite=None is required.",
                impact="Cookies may be dropped by browsers or sent in unintended cross-site contexts.",
                fingerprint="cookie:samesite_none_insecure",
                affected_component="Set-Cookie",
            )
        )
    return findings
