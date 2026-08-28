from app.scanners.types import FetchResult, Finding

HEADER_SPECS = [
    {
        "name": "content-security-policy",
        "title": "Missing Content Security Policy",
        "fingerprint": "header_missing:csp",
        "severity": "high",
        "affected": "Content-Security-Policy",
        "description": "No Content-Security-Policy header was returned. CSP helps reduce the impact of certain client-side injection attacks by restricting script and resource origins.",
        "impact": "May increase exposure to cross-site scripting and unwanted third-party script execution.",
        "recommendation": "Implement a Content-Security-Policy that allowlists trusted script, style, and resource origins. Avoid unsafe-inline and unsafe-eval unless strictly required.",
        "weak_check": lambda value: "unsafe-inline" in value and "script-src" in value,
        "weak_title": "Weak Content Security Policy",
        "weak_fingerprint": "header_weak:csp",
        "weak_severity": "medium",
        "weak_evidence": "CSP includes unsafe-inline for scripts",
    },
    {
        "name": "strict-transport-security",
        "title": "Missing HTTP Strict Transport Security",
        "fingerprint": "header_missing:hsts",
        "severity": "medium",
        "affected": "Strict-Transport-Security",
        "description": "HSTS was not present. Browsers are not instructed to always use HTTPS for this host.",
        "impact": "Users visiting over HTTP may be more susceptible to protocol downgrade or SSL-stripping on insecure networks.",
        "recommendation": "Send Strict-Transport-Security with a long max-age (for example 31536000) and includeSubDomains once HTTPS is stable.",
        "https_only": True,
        "weak_check": lambda value: _hsts_max_age(value) is not None and _hsts_max_age(value) < 15552000,
        "weak_title": "Short HSTS max-age",
        "weak_fingerprint": "header_weak:hsts",
        "weak_severity": "low",
        "weak_evidence": "HSTS max-age is shorter than 180 days",
    },
    {
        "name": "x-content-type-options",
        "title": "Missing X-Content-Type-Options",
        "fingerprint": "header_missing:xcto",
        "severity": "medium",
        "affected": "X-Content-Type-Options",
        "description": "The response does not include X-Content-Type-Options. Browsers may MIME-sniff responses.",
        "impact": "MIME sniffing can cause some browsers to interpret a non-script response as executable content.",
        "recommendation": "Set X-Content-Type-Options: nosniff on all responses.",
        "weak_check": lambda value: value.lower() != "nosniff",
        "weak_title": "Incorrect X-Content-Type-Options",
        "weak_fingerprint": "header_weak:xcto",
        "weak_severity": "low",
        "weak_evidence": "Header is present but not set to nosniff",
    },
    {
        "name": "x-frame-options",
        "title": "Missing clickjacking protection",
        "fingerprint": "header_missing:xfo",
        "severity": "medium",
        "affected": "X-Frame-Options / frame-ancestors",
        "description": "Neither X-Frame-Options nor a CSP frame-ancestors directive was found.",
        "impact": "The page may be embedded in a third-party iframe, which can enable clickjacking.",
        "recommendation": "Set X-Frame-Options: DENY or SAMEORIGIN, or use Content-Security-Policy frame-ancestors.",
    },
    {
        "name": "referrer-policy",
        "title": "Missing Referrer-Policy",
        "fingerprint": "header_missing:referrer-policy",
        "severity": "low",
        "affected": "Referrer-Policy",
        "description": "No Referrer-Policy header was returned, so browsers may send full URLs to third parties.",
        "impact": "URL paths or query strings can leak to external sites via the Referer header.",
        "recommendation": "Set Referrer-Policy to a restrictive value such as strict-origin-when-cross-origin or no-referrer.",
    },
    {
        "name": "permissions-policy",
        "title": "Missing Permissions-Policy",
        "fingerprint": "header_missing:permissions-policy",
        "severity": "low",
        "affected": "Permissions-Policy",
        "description": "Permissions-Policy is not set, so browser features are not explicitly restricted.",
        "impact": "Features such as camera, microphone, or geolocation may be available to embedded content unless otherwise constrained.",
        "recommendation": "Add a Permissions-Policy header that disables unused browser features.",
    },
]


def _hsts_max_age(value: str) -> int | None:
    for part in value.lower().split(";"):
        part = part.strip()
        if part.startswith("max-age="):
            try:
                return int(part.split("=", 1)[1].strip())
            except ValueError:
                return None
    return None


def scan_headers(fetch: FetchResult) -> list[Finding]:
    findings: list[Finding] = []
    headers = fetch.headers
    csp = headers.get("content-security-policy", "")
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    https = (fetch.scheme or "").lower() == "https" or fetch.final_url.lower().startswith("https://")

    for spec in HEADER_SPECS:
        if spec.get("https_only") and not https:
            continue
        if spec["name"] == "x-frame-options" and (headers.get("x-frame-options") or has_frame_ancestors):
            continue
        value = headers.get(spec["name"], "")
        if not value:
            findings.append(
                Finding(
                    title=spec["title"],
                    category="headers",
                    severity=spec["severity"],
                    description=spec["description"],
                    evidence=f"{spec['affected']}: NOT FOUND",
                    recommendation=spec["recommendation"],
                    impact=spec["impact"],
                    fingerprint=spec["fingerprint"],
                    affected_component=spec["affected"],
                )
            )
            continue
        weak_check = spec.get("weak_check")
        if weak_check and weak_check(value):
            findings.append(
                Finding(
                    title=spec["weak_title"],
                    category="headers",
                    severity=spec["weak_severity"],
                    description=spec["description"],
                    evidence=spec.get("weak_evidence", f"{spec['name']}: {value[:180]}"),
                    recommendation=spec["recommendation"],
                    impact=spec["impact"],
                    fingerprint=spec["weak_fingerprint"],
                    affected_component=spec["affected"],
                )
            )
    return findings
