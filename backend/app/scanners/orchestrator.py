"""Scan orchestrator: safe, non-destructive posture assessment."""

from __future__ import annotations

import logging
from typing import Callable, Optional
from urllib.parse import urlparse, urlunparse

from app.core.config import get_settings
from app.core.exceptions import AppError
from app.core.logging import log_event
from app.scanners.cookie_scanner import scan_cookies
from app.scanners.cors_csp_scanner import scan_cors, scan_csp_quality
from app.scanners.demo_target import extra_demo_findings, demo_fetch
from app.scanners.dns_email_scanner import scan_dns_email
from app.scanners.headers_scanner import scan_headers
from app.scanners.information_disclosure import scan_information_disclosure
from app.scanners.mixed_content_scanner import scan_mixed_content
from app.scanners.redirect_scanner import scan_redirects
from app.scanners.risk_engine import calculate_score, dedupe_findings
from app.scanners.ssrf import normalize_url, validate_scan_target
from app.scanners.tech_fingerprint import detect_stack, scan_tech_fingerprint
from app.scanners.tls_scanner import inspect_tls, scan_tls
from app.scanners.types import FetchResult, Finding, ScanOutcome
from app.scanners.url_scanner import fetch_url

logger = logging.getLogger(__name__)

PROGRESS_STEPS = [
    "Initializing scanner",
    "Checking HTTPS",
    "Checking TLS",
    "Checking security headers",
    "Checking cookies",
    "Checking redirects",
    "Analyzing server information",
    "Checking DNS email posture",
    "Checking mixed content and stack",
    "Calculating risk",
]

ProgressCb = Callable[[int, str], None]


def run_scan(url: str, demo_state: Optional[str] = None, progress: Optional[ProgressCb] = None) -> ScanOutcome:
    settings = get_settings()

    def report(step: int, message: str) -> None:
        if progress:
            progress(step, message)

    report(0, PROGRESS_STEPS[0])
    try:
        normalized = validate_scan_target(url)
    except AppError as exc:
        return ScanOutcome(
            findings=[],
            score=0,
            grade="Critical",
            fetch=None,
            error_code=exc.code,
            error_message=exc.message,
            target_status="failed",
        )

    host = (urlparse(normalized).hostname or "").lower()
    use_demo = settings.is_demo_enabled and host == settings.demo_hostname.lower()
    findings: list[Finding] = []

    if use_demo:
        state = demo_state or "baseline"
        fetch = demo_fetch(state, normalized)
        report(1, PROGRESS_STEPS[1])
        report(2, PROGRESS_STEPS[2])
        findings.extend(scan_tls(fetch))
        findings.extend(extra_demo_findings(state))
        report(3, PROGRESS_STEPS[3])
        findings.extend(scan_headers(fetch))
        findings.extend(scan_csp_quality(fetch))
        findings.extend(scan_cors(fetch))
        report(4, PROGRESS_STEPS[4])
        findings.extend(scan_cookies(fetch))
        report(5, PROGRESS_STEPS[5])
        findings.extend(scan_redirects(fetch, normalized))
        report(6, PROGRESS_STEPS[6])
        findings.extend(scan_information_disclosure(fetch))
        report(7, PROGRESS_STEPS[7])
        report(8, PROGRESS_STEPS[8])
        findings.extend(scan_tech_fingerprint(fetch))
        findings.extend(scan_mixed_content(fetch))
        report(9, PROGRESS_STEPS[9])
        findings = dedupe_findings(findings)
        score, grade = calculate_score(findings)
        log_event(logger, "scan completed", url=normalized, mode="demo", score=score, findings=len(findings))
        return ScanOutcome(
            findings=findings,
            score=score,
            grade=grade,
            fetch=fetch,
            extras={
                "demo": True,
                "demo_state": state,
                "stack_hints": detect_stack(fetch),
                "tls_days_remaining": fetch.tls.days_until_expiry if fetch.tls else None,
                "tls_expires_at": fetch.tls.not_after if fetch.tls else None,
            },
        )

    report(1, PROGRESS_STEPS[1])
    fetch = fetch_url(normalized)
    http_fetch = _probe_http_redirect(normalized)

    if fetch.error_code in {"timeout", "connection_failure", "dns_failure", "ssl_error", "blocked_target"} and not fetch.status_code:
        report(9, PROGRESS_STEPS[9])
        message = fetch.error_message or "The target website is unavailable."
        availability = Finding(
            title="Website unavailable" if fetch.error_code != "ssl_error" else "TLS connection failed",
            category="availability",
            severity="high" if fetch.error_code != "blocked_target" else "informational",
            description=message,
            evidence=fetch.error_code or "unavailable",
            recommendation="Confirm the URL is correct, the site is reachable from the public internet, and TLS is configured.",
            impact="SecureSight could not complete a full posture assessment.",
            fingerprint=f"availability:{fetch.error_code}",
            affected_component="Origin",
        )
        findings = [availability]
        score, grade = calculate_score(findings)
        return ScanOutcome(
            findings=findings,
            score=score,
            grade=grade,
            fetch=fetch,
            error_code=fetch.error_code,
            error_message=message,
            target_status="unavailable",
        )

    report(2, PROGRESS_STEPS[2])
    try:
        fetch.tls = inspect_tls(fetch.final_url or normalized, fetch.host)
    except AppError:
        fetch.tls = None
    findings.extend(scan_tls(fetch))

    report(3, PROGRESS_STEPS[3])
    findings.extend(scan_headers(fetch))
    findings.extend(scan_csp_quality(fetch))
    findings.extend(scan_cors(fetch))

    report(4, PROGRESS_STEPS[4])
    findings.extend(scan_cookies(fetch))

    report(5, PROGRESS_STEPS[5])
    findings.extend(scan_redirects(http_fetch or fetch, _http_url(normalized)))
    if fetch.error_code == "excessive_redirects":
        findings.extend(scan_redirects(fetch, normalized))

    report(6, PROGRESS_STEPS[6])
    findings.extend(scan_information_disclosure(fetch))
    findings.extend(_status_findings(fetch))

    report(7, PROGRESS_STEPS[7])
    findings.extend(scan_dns_email(fetch.host or host))

    report(8, PROGRESS_STEPS[8])
    findings.extend(scan_tech_fingerprint(fetch))
    findings.extend(scan_mixed_content(fetch))

    report(9, PROGRESS_STEPS[9])
    findings = dedupe_findings(findings)
    score, grade = calculate_score(findings)
    target_status = _map_status(fetch)
    log_event(
        logger,
        "scan completed",
        host=fetch.host,
        status_code=fetch.status_code,
        score=score,
        findings=len(findings),
    )
    return ScanOutcome(
        findings=findings,
        score=score,
        grade=grade,
        fetch=fetch,
        error_code=fetch.error_code,
        error_message=fetch.error_message,
        target_status=target_status,
        extras={
            "content_type": fetch.content_type,
            "elapsed_ms": fetch.elapsed_ms,
            "stack_hints": detect_stack(fetch),
            "tls_days_remaining": fetch.tls.days_until_expiry if fetch.tls else None,
            "tls_expires_at": fetch.tls.not_after if fetch.tls else None,
            "uptime_ok": target_status not in {"unavailable"},
        },
    )


def _http_url(url: str) -> str:
    parsed = urlparse(normalize_url(url))
    return urlunparse(("http", parsed.netloc, parsed.path or "/", parsed.params, parsed.query, parsed.fragment))


def _probe_http_redirect(https_url: str) -> Optional[FetchResult]:
    parsed = urlparse(https_url)
    if parsed.scheme != "https":
        return None
    try:
        return fetch_url(_http_url(https_url))
    except Exception:
        return None


def _status_findings(fetch: FetchResult) -> list[Finding]:
    code = fetch.status_code
    if code is None:
        return []
    if code == 403:
        return [
            Finding(
                title="Access restricted",
                category="availability",
                severity="informational",
                description="The origin returned HTTP 403. Header and TLS checks still ran on the response that was received.",
                evidence="HTTP 403 Forbidden",
                recommendation="If this is your site, confirm the scanner is not blocked by a WAF or bot policy.",
                impact="Some content-based checks may be incomplete.",
                fingerprint="availability:http_403",
                affected_component="HTTP status",
            )
        ]
    if code == 429:
        return [
            Finding(
                title="Origin rate limited the scanner",
                category="availability",
                severity="low",
                description="The origin returned HTTP 429. Results are based on the limited response that was returned.",
                evidence="HTTP 429 Too Many Requests",
                recommendation="Allow SecureSight's user-agent or retry the scan later.",
                impact="Assessment may be incomplete.",
                fingerprint="availability:http_429",
                affected_component="HTTP status",
            )
        ]
    if code >= 500:
        return [
            Finding(
                title="Origin returned a server error",
                category="availability",
                severity="medium",
                description="The origin returned a 5xx response while SecureSight performed a safe GET request.",
                evidence=f"HTTP {code}",
                recommendation="Inspect application and reverse-proxy error logs for the failing request.",
                impact="Users may see errors; security headers on error pages are still worth fixing.",
                fingerprint="availability:http_5xx",
                affected_component="HTTP status",
            )
        ]
    if code == 404:
        return [
            Finding(
                title="URL returned 404",
                category="availability",
                severity="informational",
                description="The scanned URL returned 404. Header, cookie, and TLS checks still apply to this response.",
                evidence="HTTP 404 Not Found",
                recommendation="Confirm the canonical homepage URL and rescan.",
                impact="Findings reflect the 404 response, which may differ from the real homepage.",
                fingerprint="availability:http_404",
                affected_component="HTTP status",
            )
        ]
    if fetch.content_type and "html" not in fetch.content_type.lower() and "text" not in fetch.content_type.lower():
        return [
            Finding(
                title="Non-HTML response",
                category="url",
                severity="informational",
                description="The URL did not return HTML. Posture checks still ran against headers and TLS.",
                evidence=f"Content-Type: {fetch.content_type}",
                recommendation="Scan the public homepage URL if you intended to assess a website.",
                impact="Body-based hints are limited.",
                fingerprint="url:non_html",
                affected_component="Content-Type",
            )
        ]
    return []


def _map_status(fetch: FetchResult) -> str:
    if fetch.status_code == 403:
        return "restricted"
    if fetch.status_code == 429:
        return "rate_limited"
    if fetch.status_code and fetch.status_code >= 500:
        return "server_error"
    if fetch.error_code:
        return "completed_with_errors"
    return "completed"
