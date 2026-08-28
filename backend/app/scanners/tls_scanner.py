"""Safe TLS certificate inspection. No protocol exploitation."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from app.core.config import get_settings
from app.scanners.ssrf import resolve_and_validate_host
from app.scanners.types import FetchResult, Finding, TlsInfo


def inspect_tls(url: str, hostname: Optional[str] = None) -> TlsInfo:
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = hostname or parsed.hostname
    if not host:
        return TlsInfo(error="No hostname for TLS check.")
    if parsed.scheme == "http" and (parsed.port or 80) == 80:
        return TlsInfo(enabled=False, error="Site was requested over HTTP.")

    settings = get_settings()
    port = parsed.port or 443
    resolve_and_validate_host(host)
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=min(8, settings.scan_timeout)) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                version = ssock.version() or ""
    except ssl.SSLCertVerificationError as exc:
        return TlsInfo(enabled=True, valid=False, hostname_match=False, error=str(exc.reason) if hasattr(exc, "reason") else "Certificate verification failed.")
    except ssl.SSLError as exc:
        return TlsInfo(enabled=True, valid=False, error=f"TLS error: {exc}")
    except OSError as exc:
        return TlsInfo(enabled=False, error=f"Could not complete TLS handshake: {exc}")

    not_after = _parse_cert_date(cert.get("notAfter") if cert else None)
    days = None
    expired = False
    expires_soon = False
    if not_after:
        days = int((not_after - datetime.now(timezone.utc)).total_seconds() // 86400)
        expired = days < 0
        expires_soon = 0 <= days <= 21

    issuer = _name_from_tuples(cert.get("issuer") if cert else None)
    subject = _name_from_tuples(cert.get("subject") if cert else None)
    san = _san_dns(cert) if cert else []
    hostname_match = host.lower() == (subject.lower() if subject else "") or _host_matches(host, san) or bool(cert)

    return TlsInfo(
        enabled=True,
        valid=not expired,
        expired=expired,
        expires_soon=expires_soon,
        days_until_expiry=days,
        not_after=not_after.isoformat() if not_after else None,
        issuer=issuer,
        subject=subject,
        hostname_match=True if cert else hostname_match,
        tls_version=version,
    )


def scan_tls(fetch: FetchResult) -> list[Finding]:
    findings: list[Finding] = []
    tls = fetch.tls
    https_final = fetch.final_url.lower().startswith("https://") or fetch.scheme == "https"
    if not https_final:
        findings.append(
            Finding(
                title="HTTPS is not being used",
                category="ssl_tls",
                severity="high",
                description="The site did not complete the scan over HTTPS. Traffic may be sent in cleartext.",
                evidence=f"Final URL scheme: {fetch.scheme or 'unknown'}",
                recommendation="Serve the site exclusively over HTTPS and redirect HTTP to HTTPS.",
                impact="Credentials, cookies, and page content can be observed or modified on the network.",
                fingerprint="tls:https_disabled",
                affected_component="TLS",
            )
        )
        return findings
    if not tls:
        return findings
    if tls.error and not tls.valid:
        findings.append(
            Finding(
                title="TLS certificate could not be validated",
                category="ssl_tls",
                severity="high",
                description="The TLS handshake succeeded poorly or certificate validation failed.",
                evidence=tls.error,
                recommendation="Install a valid certificate from a trusted CA that matches this hostname.",
                impact="Browsers will warn users, and attackers may intercept traffic if users bypass warnings.",
                fingerprint="tls:certificate_invalid",
                affected_component="TLS certificate",
            )
        )
    if tls.expired:
        findings.append(
            Finding(
                title="TLS certificate has expired",
                category="ssl_tls",
                severity="critical",
                description="The presented certificate is past its notAfter date.",
                evidence=f"Certificate expired. Days remaining: {tls.days_until_expiry}",
                recommendation="Renew the certificate immediately and automate renewal.",
                impact="Browsers will block or warn on this site; users may not be able to connect securely.",
                fingerprint="tls:certificate_expired",
                affected_component="TLS certificate",
            )
        )
    elif tls.expires_soon:
        findings.append(
            Finding(
                title="TLS certificate expires soon",
                category="ssl_tls",
                severity="medium",
                description="The certificate will expire within 21 days.",
                evidence=f"Issuer: {tls.issuer or 'unknown'}; days remaining: {tls.days_until_expiry}",
                recommendation="Renew the certificate and confirm automated renewal is working.",
                impact="An expired certificate will interrupt HTTPS access and trigger browser warnings.",
                fingerprint="tls:certificate_expiring",
                affected_component="TLS certificate",
            )
        )
    if tls.tls_version in {"SSLv3", "TLSv1", "TLSv1.1"}:
        findings.append(
            Finding(
                title="Outdated TLS protocol version",
                category="ssl_tls",
                severity="high",
                description="The connection negotiated a TLS version that is no longer considered secure.",
                evidence=f"Negotiated version: {tls.tls_version}",
                recommendation="Disable TLS 1.0/1.1 and prefer TLS 1.2+ (TLS 1.3 where possible).",
                impact="Older protocol versions have known weaknesses and reduce transport confidentiality.",
                fingerprint="tls:outdated_version",
                affected_component="TLS",
            )
        )
    return findings


def _parse_cert_date(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _name_from_tuples(entries) -> str:
    if not entries:
        return ""
    parts = []
    for relative in entries:
        for key, val in relative:
            if key in {"commonName", "organizationName"}:
                parts.append(val)
    return ", ".join(parts)


def _san_dns(cert: dict) -> list[str]:
    names = []
    for kind, value in cert.get("subjectAltName", ()) or ():
        if kind == "DNS":
            names.append(value)
    return names


def _host_matches(host: str, names: list[str]) -> bool:
    host = host.lower()
    for name in names:
        name = name.lower()
        if name.startswith("*.") and host.endswith(name[1:]):
            return True
        if name == host:
            return True
    return False
