"""Passive tech / CMS fingerprint from headers and HTML snippet."""

from __future__ import annotations

import re

from app.scanners.types import FetchResult, Finding

STACK_HINTS: list[tuple[str, re.Pattern[str], str, str]] = [
    ("wordpress", re.compile(r"wp-content|wp-includes|wordpress", re.I), "WordPress", "Keep WordPress, themes, and plugins updated; remove unused plugins; restrict xmlrpc if unused."),
    ("nextjs", re.compile(r"__NEXT_DATA__|_next/static", re.I), "Next.js", "Set security headers at the edge (Vercel/Cloudflare) and avoid exposing verbose build IDs publicly."),
    ("react", re.compile(r"data-reactroot|react-dom|__REACT", re.I), "React", "Serve a strict CSP and avoid injecting unsanitized HTML into the React tree."),
    ("shopify", re.compile(r"cdn\.shopify\.com|Shopify\.theme", re.I), "Shopify", "Use Shopify's admin security settings and review third-party app permissions."),
    ("squarespace", re.compile(r"squarespace|static\.sqsp", re.I), "Squarespace", "Enable HTTPS and review connected apps; header hardening may require platform settings."),
    ("wix", re.compile(r"wix\.com|X-Wix-", re.I), "Wix", "Configure SSL and security options in the Wix dashboard; limit third-party embeds."),
    ("drupal", re.compile(r"Drupal|drupal\.js|/sites/default/", re.I), "Drupal", "Keep core and modules patched; disable unused modules."),
    ("joomla", re.compile(r"joomla|/media/jui/", re.I), "Joomla", "Keep Joomla and extensions updated; harden admin paths."),
    ("laravel", re.compile(r"laravel_session|XSRF-TOKEN", re.I), "Laravel", "Ensure APP_DEBUG is false in production and cookies use Secure/HttpOnly."),
    ("django", re.compile(r"csrfmiddlewaretoken|django", re.I), "Django", "Keep DEBUG off; use SECURE_* settings and HSTS."),
    ("cloudflare", re.compile(r"cloudflare|cf-ray|__cf_bm", re.I), "Cloudflare", "Enable HTTPS, HSTS, and managed transform rules for security headers."),
    ("vercel", re.compile(r"x-vercel|vercel", re.I), "Vercel", "Add headers in vercel.json or the project Headers settings."),
    ("netlify", re.compile(r"netlify|x-nf-", re.I), "Netlify", "Configure _headers or netlify.toml security headers."),
]


def detect_stack(fetch: FetchResult) -> list[str]:
    blob = " ".join(
        [
            fetch.body_snippet or "",
            " ".join(f"{k}:{v}" for k, v in (fetch.headers or {}).items()),
            fetch.server or "",
            fetch.powered_by or "",
        ]
    )
    hits = []
    for key, pattern, _label, _advice in STACK_HINTS:
        if pattern.search(blob) and key not in hits:
            hits.append(key)
    return hits


def scan_tech_fingerprint(fetch: FetchResult) -> list[Finding]:
    findings: list[Finding] = []
    stacks = detect_stack(fetch)
    if stacks:
        labels = []
        advice = []
        for key, _pat, label, tip in STACK_HINTS:
            if key in stacks:
                labels.append(label)
                advice.append(f"{label}: {tip}")
        findings.append(
            Finding(
                title=f"Technology signals: {', '.join(labels)}",
                category="tech_stack",
                severity="informational",
                description="Passive fingerprinting from HTML/headers suggests these technologies. This is not proof of version or exploitability.",
                evidence=", ".join(labels),
                recommendation=" ".join(advice[:4]),
                impact="Knowing the stack helps apply the right header and platform hardening guidance.",
                fingerprint=f"tech:{'|'.join(sorted(stacks))}",
                affected_component="Stack fingerprint",
            )
        )

    generator = re.search(
        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
        fetch.body_snippet or "",
        re.I,
    )
    if generator:
        findings.append(
            Finding(
                title="Generator meta tag exposes platform",
                category="tech_stack",
                severity="low",
                description="A generator meta tag advertises the CMS/platform to visitors and scanners.",
                evidence=generator.group(1)[:160],
                recommendation="Remove or neutralize the generator meta tag in production themes/templates.",
                impact="Slightly helps attackers choose CMS-specific reconnaissance paths.",
                fingerprint="tech:generator_meta",
                affected_component="HTML meta generator",
            )
        )
    return findings
