"""CORS observation + deeper CSP quality scoring (defensive)."""

from __future__ import annotations

import re

from app.scanners.types import FetchResult, Finding


def scan_csp_quality(fetch: FetchResult) -> list[Finding]:
    findings: list[Finding] = []
    headers = {k.lower(): v for k, v in (fetch.headers or {}).items()}
    csp = headers.get("content-security-policy") or headers.get("content-security-policy-report-only") or ""
    report_only = bool(headers.get("content-security-policy-report-only")) and not headers.get("content-security-policy")

    if report_only:
        findings.append(
            Finding(
                title="CSP is report-only",
                category="headers",
                severity="medium",
                description="Only Content-Security-Policy-Report-Only is set, so browsers will not enforce the policy.",
                evidence="Content-Security-Policy-Report-Only present without enforcing CSP",
                recommendation="Promote a tested policy to Content-Security-Policy after reviewing reports.",
                impact="XSS mitigations are not enforced while the policy remains report-only.",
                fingerprint="header_weak:csp_report_only",
                affected_component="Content-Security-Policy",
            )
        )

    if not csp:
        return findings

    lower = csp.lower()
    if re.search(r"(default-src|script-src)\s+[^;]*\*", lower):
        findings.append(
            Finding(
                title="CSP allows any origin with *",
                category="headers",
                severity="high",
                description="The CSP includes a wildcard source for default-src or script-src, which weakens script controls.",
                evidence=csp[:220],
                recommendation="Replace * with explicit trusted hosts; prefer nonces/hashes for scripts.",
                impact="Nearly any origin can supply scripts/resources under a wildcard policy.",
                fingerprint="header_weak:csp_wildcard",
                affected_component="Content-Security-Policy",
            )
        )
    if "unsafe-eval" in lower:
        findings.append(
            Finding(
                title="CSP allows unsafe-eval",
                category="headers",
                severity="medium",
                description="script-src (or default-src) permits unsafe-eval, which enables string-to-code evaluation.",
                evidence="unsafe-eval present in CSP",
                recommendation="Remove unsafe-eval and refactor code that depends on eval/new Function.",
                impact="XSS payloads that use eval-style APIs are easier to execute.",
                fingerprint="header_weak:csp_unsafe_eval",
                affected_component="Content-Security-Policy",
            )
        )
    if "object-src" not in lower and "default-src" not in lower:
        findings.append(
            Finding(
                title="CSP missing object-src / default-src",
                category="headers",
                severity="low",
                description="The policy does not set object-src or default-src, leaving plugin/object fallbacks less constrained.",
                evidence=csp[:220],
                recommendation="Add object-src 'none' and a restrictive default-src.",
                impact="Legacy plugin vectors and unconstrained fetches are more likely.",
                fingerprint="header_weak:csp_object_src",
                affected_component="Content-Security-Policy",
            )
        )
    return findings


def scan_cors(fetch: FetchResult) -> list[Finding]:
    findings: list[Finding] = []
    headers = {k.lower(): v for k, v in (fetch.headers or {}).items()}
    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    if not acao:
        return findings

    if acao == "*" and acac == "true":
        findings.append(
            Finding(
                title="CORS allows any origin with credentials",
                category="cors",
                severity="high",
                description="Access-Control-Allow-Origin is * while Allow-Credentials is true. Browsers reject this combination, but it signals a misconfigured API.",
                evidence=f"ACAO={acao}; ACAC={acac}",
                recommendation="Never combine * with credentials. Reflect only trusted origins explicitly.",
                impact="Misconfigured CORS often leads operators to loosen checks further under pressure.",
                fingerprint="cors:star_with_credentials",
                affected_component="CORS",
            )
        )
    elif acao == "*":
        findings.append(
            Finding(
                title="CORS allows any origin",
                category="cors",
                severity="medium",
                description="Access-Control-Allow-Origin is set to *, so any website can read this response from a browser if credentials are not required.",
                evidence=f"Access-Control-Allow-Origin: {acao}",
                recommendation="Reflect only specific trusted origins for authenticated or sensitive APIs.",
                impact="Cross-site scripts can read public API responses that were not meant for arbitrary sites.",
                fingerprint="cors:allow_any_origin",
                affected_component="CORS",
            )
        )
    elif acao.lower() not in {"null"} and acac == "true":
        findings.append(
            Finding(
                title="CORS reflects an origin with credentials",
                category="cors",
                severity="low",
                description="The response allows a specific origin with credentials. Confirm this origin is intentional and tightly controlled.",
                evidence=f"ACAO={acao}; ACAC={acac}",
                recommendation="Maintain an allowlist of trusted front-end origins; avoid reflecting arbitrary Origin headers.",
                impact="If the allowlist is wrong, authenticated browser sessions can be read cross-site.",
                fingerprint="cors:credentialed_origin",
                affected_component="CORS",
            )
        )
    return findings
