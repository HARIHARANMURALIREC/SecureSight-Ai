"""Passive third-party resource discovery and inherited-risk scoring."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from publicsuffix2 import get_sld

from app.scanners.types import FetchResult

MAPPING_PATH = Path(__file__).resolve().parents[1] / "third_party_domains.json"
with MAPPING_PATH.open(encoding="utf-8") as mapping_file:
    CATEGORY_MAPPING: dict[str, list[str]] = json.load(mapping_file)

CATEGORY_WEIGHTS = {
    "payment": 20,
    "chat_support": 12,
    "advertising": 8,
    "analytics": 6,
    "unknown": 8,
    "cdn_font": 3,
}
KNOWN_HOST_PATTERN = re.compile(
    r"(?:https?:)?//([a-z0-9][a-z0-9.-]*\.[a-z]{2,})(?::\d+)?",
    re.IGNORECASE,
)


@dataclass
class DetectedResource:
    domain: str
    observed_host: str
    scheme: str
    occurrence_count: int = 1
    category: str = "unknown"


def extract_third_party_resources(fetch: FetchResult, cap: Optional[int] = None) -> list[DetectedResource]:
    """Extract resource domains without executing page JavaScript."""
    html = fetch.body_snippet or ""
    if not html:
        return []

    base_url = fetch.final_url or fetch.requested_url
    page_root = registrable_domain(fetch.host or urlparse(base_url).hostname or "")
    resources: dict[str, DetectedResource] = {}
    soup = BeautifulSoup(html, "html.parser")

    for tag in soup.find_all(["script", "iframe", "link"]):
        attribute = "src" if tag.name in {"script", "iframe"} else "href"
        if tag.name == "link":
            rel = tag.get("rel") or []
            rel_values = [rel] if isinstance(rel, str) else rel
            if "stylesheet" not in {str(value).lower() for value in rel_values}:
                continue
        raw_url = tag.get(attribute)
        _add_resource(resources, raw_url, base_url, page_root)

    # Inline tag-manager snippets often contain a vendor URL even before a
    # browser executes them. Only mapped hosts are included to avoid treating
    # arbitrary prose in the page as a loaded third-party service.
    for match in KNOWN_HOST_PATTERN.finditer(html):
        host = match.group(1).lower().strip(".")
        root = registrable_domain(host)
        if classify_domain(host, root) != "unknown":
            _add_resource(resources, match.group(0), base_url, page_root)

    ordered = sorted(resources.values(), key=lambda item: (-item.occurrence_count, item.domain))
    return ordered[:cap] if cap else ordered


def calculate_inherited_risk(third_party_domains: list[dict[str, Any]]) -> dict[str, Any]:
    """Return a separate 0-100 vendor risk score; unknowns are excluded."""
    contributions: list[dict[str, Any]] = []
    unknown_count = 0
    for item in third_party_domains:
        if item.get("risk_level") == "unknown" or item.get("assessed") is False:
            unknown_count += 1
            continue
        category = item.get("category") or "unknown"
        contribution = CATEGORY_WEIGHTS.get(category, CATEGORY_WEIGHTS["unknown"])
        if item.get("https_enforced") is False:
            contribution += 25
        if item.get("tls_valid") is False:
            contribution += 35
        if item.get("hsts_present") is False:
            contribution += 8
        if item.get("breach_flag") is True:
            contribution += 30
        contribution = min(100, contribution)
        contributions.append(
            {
                "domain": item.get("domain", ""),
                "category": category,
                "contribution": contribution,
            }
        )

    if not contributions:
        score = None
        level = "unknown" if unknown_count else "none"
    else:
        score = max(0, 100 - sum(item["contribution"] for item in contributions))
        level = risk_level_for_score(score)
    return {
        "inherited_risk_score": score,
        "risk_level": level,
        "breakdown": {
            "assessed_count": len(contributions),
            "unknown_count": unknown_count,
            "contributions": contributions,
        },
    }


def risk_level_for_score(score: Optional[float]) -> str:
    if score is None:
        return "unknown"
    if score >= 90:
        return "low"
    if score >= 75:
        return "medium"
    if score >= 50:
        return "high"
    return "critical"


def combined_exposure(primary_score: Optional[float], vendor_score: Optional[float], vendor_level: str) -> str:
    """Qualitative label only; this intentionally is not a blended score."""
    if primary_score is None or vendor_score is None:
        return "unknown" if vendor_level in {"unknown", "none"} else "medium"
    if primary_score < 25 or vendor_score < 25:
        return "critical"
    if primary_score < 50 or vendor_score < 50:
        return "high"
    if primary_score < 75 or vendor_score < 75:
        return "medium"
    return "low"


def classify_domain(observed_host: str, root_domain: Optional[str] = None) -> str:
    host = (observed_host or "").lower().strip(".")
    root = (root_domain or registrable_domain(host)).lower()
    matches: list[tuple[int, str]] = []
    for category, domains in CATEGORY_MAPPING.items():
        for domain in domains:
            candidate = domain.lower()
            if host == candidate or host.endswith("." + candidate):
                matches.append((len(candidate), category))
            elif root == candidate:
                matches.append((len(candidate), category))
    return max(matches, default=(0, "unknown"))[1]


def registrable_domain(host: str) -> str:
    value = (host or "").lower().strip(".")
    if not value:
        return ""
    try:
        return (get_sld(value) or value).lower().strip(".")
    except Exception:
        return value


def _add_resource(
    resources: dict[str, DetectedResource],
    raw_url: Any,
    base_url: str,
    page_root: str,
) -> None:
    if not raw_url:
        return
    absolute = urljoin(base_url, str(raw_url).strip())
    parsed = urlparse(absolute)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return
    observed_host = parsed.hostname.lower().strip(".")
    domain = registrable_domain(observed_host)
    if not domain or domain == page_root:
        return
    category = classify_domain(observed_host, domain)
    existing = resources.get(domain)
    if existing:
        existing.occurrence_count += 1
        if parsed.scheme == "http":
            existing.scheme = "http"
        if existing.category == "unknown" and category != "unknown":
            existing.category = category
        return
    resources[domain] = DetectedResource(
        domain=domain,
        observed_host=observed_host,
        scheme=parsed.scheme,
        category=category,
    )
