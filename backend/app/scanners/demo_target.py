"""Deterministic demo target. Never presented as a live production scan of a real host."""

from __future__ import annotations

from app.scanners.types import CookieMeta, FetchResult, Finding, TlsInfo

STATES = ("baseline", "csp_removed", "resolved")


def demo_fetch(state: str, url: str) -> FetchResult:
    headers = {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff",
        "x-frame-options": "SAMEORIGIN",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=(), microphone=(), geolocation=()",
        "content-type": "text/html; charset=utf-8",
        "server": "cloudflare",
    }
    cookies = [
        CookieMeta(name="session", secure=True, httponly=True, samesite="Lax"),
    ]
    if state == "baseline":
        headers["content-security-policy"] = "default-src 'self'; script-src 'self'"
    elif state == "csp_removed":
        pass
    elif state == "resolved":
        headers["content-security-policy"] = "default-src 'self'; script-src 'self'"
        headers["permissions-policy"] = "camera=(), microphone=(), geolocation=(), payment=()"

    return FetchResult(
        requested_url=url,
        final_url="https://demo-business.securesight.local/",
        scheme="https",
        host="demo-business.securesight.local",
        status_code=200,
        elapsed_ms=42,
        content_type="text/html; charset=utf-8",
        headers=headers,
        cookies=cookies,
        tls=TlsInfo(
            enabled=True,
            valid=True,
            days_until_expiry=80 if state != "csp_removed" else 12,
            issuer="Demo CA, Let's Encrypt analog",
            subject="demo-business.securesight.local",
            hostname_match=True,
            tls_version="TLSv1.3",
        ),
        server="cloudflare",
    )


def extra_demo_findings(state: str) -> list[Finding]:
    extra: list[Finding] = []
    if state == "csp_removed":
        extra.append(
            Finding(
                title="TLS certificate expires soon",
                category="ssl_tls",
                severity="medium",
                description="Demo state includes an upcoming certificate expiry so monitoring alerts can be shown.",
                evidence="Issuer: Demo CA; days remaining: 12",
                recommendation="Renew the certificate and confirm automated renewal is working.",
                impact="An expired certificate will interrupt HTTPS access and trigger browser warnings.",
                fingerprint="tls:certificate_expiring",
                affected_component="TLS certificate",
            )
        )
    return extra
