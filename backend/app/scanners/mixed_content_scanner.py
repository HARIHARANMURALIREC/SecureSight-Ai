"""Mixed content checks on HTTPS HTML responses."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from app.scanners.types import FetchResult, Finding

ATTR_PATTERN = re.compile(
    r"""(?is)<(?:script|iframe|img|source|link|video|audio|embed|object)\b[^>]+(?:src|href)\s*=\s*['"](http://[^'"]+)['"]"""
)


def scan_mixed_content(fetch: FetchResult) -> list[Finding]:
    final = fetch.final_url or fetch.requested_url
    if not final.lower().startswith("https://"):
        return []
    body = fetch.body_snippet or ""
    if not body:
        return []
    http_assets = ATTR_PATTERN.findall(body)
    if not http_assets:
        # also catch plain http URLs in inline contexts
        http_assets = re.findall(r"https?://[^\s\"'<>]+", body)
        http_assets = [u for u in http_assets if u.lower().startswith("http://")]
    if not http_assets:
        return []

    samples = []
    for url in http_assets:
        host = urlparse(url).hostname or url
        if host not in samples:
            samples.append(host)
        if len(samples) >= 6:
            break

    scriptish = [u for u in http_assets if re.search(r"<script|src=['\"]http://", body, re.I) or u.endswith(".js")]
    severity = "high" if scriptish else "medium"
    return [
        Finding(
            title="Mixed content on HTTPS page",
            category="mixed_content",
            severity=severity,
            description="The HTTPS page references one or more http:// assets. Modern browsers may block active mixed content.",
            evidence=f"HTTP asset hosts: {', '.join(samples)}",
            recommendation="Serve all scripts, styles, frames, and media over HTTPS (or protocol-relative/HTTPS URLs).",
            impact="Scripts loaded over HTTP can be modified on the network; browsers may break page features.",
            fingerprint="mixed_content:http_assets",
            affected_component="HTML assets",
        )
    ]
