"""Deterministic remediation used when Groq is unavailable."""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field


class AiStructuredResult(BaseModel):
    summary: str
    severity_explanation: str = ""
    impact: str
    root_cause: str = ""
    remediation: str
    code_example: str = ""
    verification_steps: str = ""
    source: str = "fallback"
    fallback_notice: Optional[str] = None


TEMPLATES: dict[str, dict[str, str]] = {
    "header_missing:csp": {
        "summary": "The site does not send a Content-Security-Policy header.",
        "severity_explanation": "Missing CSP is typically High because it removes a strong browser control against unwanted script execution.",
        "impact": "If a cross-site scripting bug exists, the browser has fewer restrictions on where scripts can run.",
        "root_cause": "The origin or CDN is not configured to emit Content-Security-Policy.",
        "remediation": "Define a policy that allowlists trusted script and style origins. Start in report-only, then enforce.",
        "code_example": "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'",
        "verification_steps": "Reload the homepage and confirm content-security-policy is present in response headers. Re-run a SecureSight scan.",
    },
    "header_missing:hsts": {
        "summary": "HSTS is not enabled, so browsers are not forced onto HTTPS.",
        "severity_explanation": "Medium on HTTPS sites: visitors who use HTTP are not automatically upgraded by the browser.",
        "impact": "First visits over HTTP can be observed or modified on hostile networks.",
        "root_cause": "Strict-Transport-Security is not set on the HTTPS response.",
        "remediation": "Add HSTS with a long max-age after confirming HTTPS works for all hosts you include.",
        "code_example": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "verification_steps": "Check the HTTPS homepage headers for Strict-Transport-Security and rescan.",
    },
    "header_missing:xcto": {
        "summary": "X-Content-Type-Options is missing, so MIME sniffing is not disabled.",
        "severity_explanation": "Medium: browsers may interpret responses as a different content type.",
        "impact": "Some content-type confusion bugs become easier to exploit in older browsers.",
        "root_cause": "The header is not configured on the web server or application.",
        "remediation": "Set X-Content-Type-Options: nosniff globally.",
        "code_example": "X-Content-Type-Options: nosniff",
        "verification_steps": "Confirm the header on HTML and API responses, then rescan.",
    },
    "header_missing:xfo": {
        "summary": "The page can be framed by other origins unless CSP frame-ancestors is set.",
        "severity_explanation": "Medium clickjacking exposure for interactive pages.",
        "impact": "A third-party page may overlay UI and trick users into clicking actions.",
        "root_cause": "X-Frame-Options and CSP frame-ancestors are both absent.",
        "remediation": "Set X-Frame-Options: SAMEORIGIN or DENY, or CSP frame-ancestors 'self'.",
        "code_example": "X-Frame-Options: SAMEORIGIN",
        "verification_steps": "Confirm the header or frame-ancestors directive, then rescan.",
    },
    "cookie:secure_missing": {
        "summary": "At least one cookie is missing the Secure attribute.",
        "severity_explanation": "Medium on HTTPS sites because cookies may be sent over HTTP.",
        "impact": "Session tokens can be intercepted on insecure networks.",
        "root_cause": "Cookie flags are incomplete in the application or reverse proxy.",
        "remediation": "Set Secure (and preferably HttpOnly and SameSite) on authentication cookies.",
        "code_example": "Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax",
        "verification_steps": "Inspect Set-Cookie metadata only in DevTools (Application > Cookies) and rescan. Do not share cookie values.",
    },
    "tls:certificate_expiring": {
        "summary": "The TLS certificate will expire soon.",
        "severity_explanation": "Medium: expiry is predictable and will become Critical if ignored.",
        "impact": "Browsers will warn or block users when the certificate expires.",
        "root_cause": "Certificate renewal is not automated or the calendar window was missed.",
        "remediation": "Renew the certificate and enable auto-renewal (ACME/Let's Encrypt or your CA).",
        "code_example": "# certbot renew --dry-run\n# Confirm your load balancer or origin presents the new certificate.",
        "verification_steps": "Check notAfter on the live certificate and rescan in SecureSight.",
    },
    "tls:https_disabled": {
        "summary": "The site is not completing the assessment over HTTPS.",
        "severity_explanation": "High because transport encryption is missing for this URL.",
        "impact": "Page content and cookies can be read or modified on the network.",
        "root_cause": "HTTPS is not configured or HTTP is the only reachable endpoint.",
        "remediation": "Install a valid certificate, serve HTTPS, and redirect HTTP to HTTPS.",
        "code_example": "server {\n  listen 80;\n  return 301 https://$host$request_uri;\n}",
        "verification_steps": "Open the site with https:// and confirm a padlock, then rescan.",
    },
    "redirect:http_to_https_missing": {
        "summary": "HTTP requests are not redirected to HTTPS.",
        "severity_explanation": "Medium: users who type http:// stay on cleartext.",
        "impact": "First hop remains unencrypted until a user manually uses HTTPS.",
        "root_cause": "No 301/302 from port 80 to the HTTPS canonical URL.",
        "remediation": "Redirect HTTP to HTTPS at the load balancer or web server.",
        "code_example": "return 301 https://$host$request_uri;",
        "verification_steps": "curl -I http://your-domain and confirm a Location: https:// header, then rescan.",
    },
    "info:x_powered_by": {
        "summary": "X-Powered-By discloses framework information.",
        "severity_explanation": "Informational: this is reconnaissance data, not a confirmed vulnerability.",
        "impact": "Helps others map the stack. It does not mean the site is exploitable.",
        "root_cause": "Default framework header is enabled.",
        "remediation": "Disable X-Powered-By in the application (for example app.disable('x-powered-by') in Express).",
        "code_example": "app.disable('x-powered-by');",
        "verification_steps": "Confirm the header is absent and rescan.",
    },
}

STACK_EXAMPLES = {
    "nginx": "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'\" always;\nadd_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\nadd_header X-Content-Type-Options nosniff always;",
    "apache": "Header always set Content-Security-Policy \"default-src 'self'; script-src 'self'\"\nHeader always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\nHeader always set X-Content-Type-Options nosniff",
    "express": "app.disable('x-powered-by');\napp.use(helmet({\n  contentSecurityPolicy: { directives: { defaultSrc: [\"'self'\"] } },\n  hsts: { maxAge: 31536000, includeSubDomains: true },\n}));",
    "cloudflare": "In Cloudflare Dashboard: SSL/TLS → Edge Certificates (enable HTTPS), then Rules → Transform Rules / Response Header Transform to set CSP, HSTS, X-Content-Type-Options, and Referrer-Policy.",
}


def fallback_for_finding(fingerprint: str, title: str, recommendation: str, impact: str, stack_hint: Optional[str] = None) -> AiStructuredResult:
    template = TEMPLATES.get(fingerprint)
    if template:
        result = AiStructuredResult(**template, source="fallback")
    else:
        result = AiStructuredResult(
            summary=title,
            severity_explanation="Severity comes from SecureSight's deterministic scoring rules for this finding type.",
            impact=impact or "Review the evidence and apply the scanner recommendation.",
            root_cause="The scanner observed a configuration or transport posture issue on the authorized target.",
            remediation=recommendation,
            code_example="",
            verification_steps="Apply the recommended configuration on a staging environment, then rescan the authorized URL.",
            source="fallback",
        )
    hint = (stack_hint or "").lower()
    if hint in STACK_EXAMPLES:
        result.code_example = STACK_EXAMPLES[hint]
    result.fallback_notice = "AI analysis temporarily unavailable. Showing standard remediation guidance."
    return result
