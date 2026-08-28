"""Shared-cache third-party assessment orchestration."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AppError
from app.models import Scan, ScanThirdPartyDomain, ThirdPartyDomain, ThirdPartyScan, Website
from app.models.user import utcnow
from app.scanners.third_party import (
    calculate_inherited_risk,
    combined_exposure,
    extract_third_party_resources,
)
from app.scanners.tls_scanner import inspect_tls
from app.scanners.url_scanner import fetch_url
from app.scanners.types import FetchResult

logger = logging.getLogger(__name__)


def assess_third_party_for_scan(
    db: Session,
    scan: Scan,
    fetch: FetchResult,
) -> ThirdPartyScan:
    settings = get_settings()
    resources = extract_third_party_resources(fetch, cap=settings.third_party_domain_cap)
    if fetch.error_code and not fetch.body_snippet:
        return record_unavailable(db, scan)

    now = utcnow()
    domains = [resource.domain for resource in resources]
    cached = (
        db.query(ThirdPartyDomain)
        .filter(ThirdPartyDomain.domain.in_(domains))
        .all()
        if domains
        else []
    )
    cache_by_domain = {row.domain: row for row in cached}
    vendor_results: list[dict[str, Any]] = []
    snapshots: list[dict[str, Any]] = []

    for resource in resources:
        cache = cache_by_domain.get(resource.domain)
        if not cache or not _is_fresh(cache.last_checked_at, settings.third_party_cache_ttl_hours, now):
            assessment = _assess_domain(resource.domain, resource.category)
            if not cache:
                cache = ThirdPartyDomain(domain=resource.domain)
                db.add(cache)
            cache.category = resource.category
            cache.last_checked_at = now
            cache.https_enforced = assessment["https_enforced"]
            cache.tls_valid = assessment["tls_valid"]
            cache.hsts_present = assessment["hsts_present"]
            cache.breach_flag = assessment["breach_flag"]
            cache.risk_level = assessment["risk_level"]
            db.add(cache)
            db.flush()
        else:
            assessment = _cache_to_assessment(cache)

        result = {
            "domain": resource.domain,
            "category": resource.category if resource.category != "unknown" else cache.category,
            "assessed": assessment["assessed"],
            "https_enforced": assessment["https_enforced"],
            "tls_valid": assessment["tls_valid"],
            "hsts_present": assessment["hsts_present"],
            "breach_flag": assessment["breach_flag"],
            "risk_level": assessment["risk_level"],
        }
        result["issues"] = _issues_for(resource, result)
        vendor_results.append(result)
        snapshots.append(
            {
                "third_party_domain_id": cache.id,
                "domain": resource.domain,
                "category": result["category"],
                "observed_host": resource.observed_host,
                "occurrence_count": resource.occurrence_count,
                "risk_level": result["risk_level"],
                "https_enforced": result["https_enforced"],
                "tls_valid": result["tls_valid"],
                "hsts_present": result["hsts_present"],
                "breach_flag": result["breach_flag"],
                "last_checked_at": cache.last_checked_at,
                "issues_json": json.dumps(result["issues"]),
            }
        )

    score = calculate_inherited_risk(vendor_results)
    summary = ThirdPartyScan(
        scan_id=scan.id,
        website_id=scan.website_id,
        status="no_domains" if not resources else "complete",
        detected_count=len(resources),
        assessed_count=score["breakdown"]["assessed_count"],
        vendor_risk_score=score["inherited_risk_score"],
        risk_level=score["risk_level"],
        combined_exposure=combined_exposure(scan.score, score["inherited_risk_score"], score["risk_level"]),
        breakdown_json=json.dumps(score["breakdown"]),
    )
    db.add(summary)
    db.flush()
    for snapshot in snapshots:
        db.add(ScanThirdPartyDomain(third_party_scan_id=summary.id, **snapshot))
    db.commit()
    db.refresh(summary)
    return summary


def record_unavailable(db: Session, scan: Scan) -> ThirdPartyScan:
    summary = ThirdPartyScan(
        scan_id=scan.id,
        website_id=scan.website_id,
        status="unavailable",
        risk_level="unknown",
        combined_exposure="unknown",
        breakdown_json=json.dumps({"assessed_count": 0, "unknown_count": 0, "contributions": []}),
    )
    db.add(summary)
    db.commit()
    db.refresh(summary)
    return summary


def latest_third_party_risk(db: Session, website: Website) -> dict[str, Any]:
    summary = (
        db.query(ThirdPartyScan)
        .filter(ThirdPartyScan.website_id == website.id)
        .order_by(ThirdPartyScan.created_at.desc())
        .first()
    )
    if not summary:
        return _empty_response(website)

    scan = db.query(Scan).filter(Scan.id == summary.scan_id).first()
    snapshots = (
        db.query(ScanThirdPartyDomain)
        .filter(ScanThirdPartyDomain.third_party_scan_id == summary.id)
        .all()
    )
    return {
        "website_id": website.id,
        "scan_id": scan.id if scan else None,
        "primary_score": scan.score if scan else website.current_score,
        "status": summary.status,
        "detected_count": summary.detected_count,
        "assessed_count": summary.assessed_count,
        "vendor_risk_score": summary.vendor_risk_score,
        "risk_level": summary.risk_level,
        "combined_exposure": summary.combined_exposure,
        "breakdown": _json_object(summary.breakdown_json),
        "ai_summary": summary.ai_summary,
        "domains": [
            {
                "domain": row.domain,
                "category": row.category,
                "observed_host": row.observed_host,
                "occurrence_count": row.occurrence_count,
                "risk_level": row.risk_level,
                "https_enforced": row.https_enforced,
                "tls_valid": row.tls_valid,
                "hsts_present": row.hsts_present,
                "breach_flag": row.breach_flag,
                "last_checked_at": row.last_checked_at,
                "issues": _json_list(row.issues_json),
            }
            for row in snapshots
        ],
    }


def _assess_domain(domain: str, category: str) -> dict[str, Any]:
    try:
        response = fetch_url(f"https://{domain}/")
        http_response = fetch_url(f"http://{domain}/")
        tls = inspect_tls(f"https://{domain}/")
        if response.error_code and response.status_code is None:
            return _unknown_assessment()
        https_enforced = (
            http_response.final_url.lower().startswith("https://")
            if http_response.status_code is not None
            else None
        )
        tls_valid = tls.valid if tls else None
        hsts_present = "strict-transport-security" in {key.lower() for key in response.headers}
        breach_flag = assess_breach_history(domain)
        posture = {
            "domain": domain,
            "category": category,
            "assessed": True,
            "https_enforced": https_enforced,
            "tls_valid": tls_valid,
            "hsts_present": hsts_present,
            "breach_flag": breach_flag,
        }
        score = calculate_inherited_risk([posture])
        return {
            **posture,
            "risk_level": score["risk_level"],
        }
    except (AppError, OSError, TimeoutError):
        return _unknown_assessment()
    except Exception:
        logger.exception("third-party assessment failed for %s", domain)
        return _unknown_assessment()


def assess_breach_history(domain: str) -> Optional[bool]:
    """Reserved interface for a future threat-intelligence provider."""
    _ = domain
    return None


def _cache_to_assessment(cache: ThirdPartyDomain) -> dict[str, Any]:
    return {
        "domain": cache.domain,
        "category": cache.category,
        "assessed": cache.risk_level != "unknown",
        "https_enforced": cache.https_enforced,
        "tls_valid": cache.tls_valid,
        "hsts_present": cache.hsts_present,
        "breach_flag": cache.breach_flag,
        "risk_level": cache.risk_level,
    }


def _unknown_assessment() -> dict[str, Any]:
    return {
        "assessed": False,
        "https_enforced": None,
        "tls_valid": None,
        "hsts_present": None,
        "breach_flag": None,
        "risk_level": "unknown",
    }


def _issues_for(resource, result: dict[str, Any]) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    if resource.scheme == "http":
        issues.append(
            {
                "title": "Third-party resource loaded over HTTP",
                "severity": "high",
                "description": "The page references this vendor over an unencrypted HTTP URL.",
                "evidence": f"{resource.observed_host} was observed with scheme http.",
                "impact": "Visitors could receive or modify the resource over an insecure connection.",
                "recommendation": "Load the vendor resource only over HTTPS and confirm the vendor supports secure delivery.",
            }
        )
    if result["https_enforced"] is False:
        issues.append(_issue("Vendor HTTPS could not be confirmed", "high", "The vendor endpoint did not complete an HTTPS check."))
    if result["tls_valid"] is False:
        issues.append(_issue("Vendor TLS certificate is invalid", "critical", "The vendor certificate could not be validated."))
    if result["hsts_present"] is False:
        issues.append(_issue("Vendor HSTS is missing", "medium", "The vendor response did not include Strict-Transport-Security."))
    if result["breach_flag"] is True:
        issues.append(_issue("Vendor reputation requires review", "high", "A configured threat-intelligence provider flagged this vendor."))
    if not result["assessed"]:
        issues.append(_issue("Vendor assessment unavailable", "informational", "The vendor could not be assessed within the scan timeout."))
    return issues


def _issue(title: str, severity: str, description: str) -> dict[str, str]:
    return {
        "title": title,
        "severity": severity,
        "description": description,
        "evidence": description,
        "impact": "Treat this vendor as unknown until its security posture can be verified.",
        "recommendation": "Review the vendor's security documentation and retry the assessment later.",
    }


def _is_fresh(value: Optional[datetime], ttl_hours: int, now: datetime) -> bool:
    if not value:
        return False
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value >= now - timedelta(hours=ttl_hours)


def _json_object(value: str) -> dict[str, Any]:
    try:
        parsed = json.loads(value or "{}")
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, ValueError):
        return {}


def _json_list(value: str) -> list[dict[str, Any]]:
    try:
        parsed = json.loads(value or "[]")
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def _empty_response(website: Website) -> dict[str, Any]:
    return {
        "website_id": website.id,
        "scan_id": None,
        "primary_score": website.current_score,
        "status": "unavailable",
        "detected_count": 0,
        "assessed_count": 0,
        "vendor_risk_score": None,
        "risk_level": "unknown",
        "combined_exposure": "unknown",
        "breakdown": {"assessed_count": 0, "unknown_count": 0, "contributions": []},
        "ai_summary": None,
        "domains": [],
    }
