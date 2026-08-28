from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import log_event
from app.models import Scan, ScanComparison, User, Vulnerability, Website
from app.notifications.notification_service import emit_alert

logger = logging.getLogger(__name__)


def fingerprints_for_scan(db: Session, scan: Scan) -> dict[str, Vulnerability]:
    rows = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    return {row.fingerprint: row for row in rows}


def compare_scans(db: Session, website: Website, previous: Scan, current: Scan) -> ScanComparison:
    prev_map = fingerprints_for_scan(db, previous)
    curr_map = fingerprints_for_scan(db, current)
    new_fps = sorted(set(curr_map) - set(prev_map))
    resolved_fps = sorted(set(prev_map) - set(curr_map))
    changed = []
    for fp in set(prev_map) & set(curr_map):
        if prev_map[fp].severity != curr_map[fp].severity:
            changed.append({"fingerprint": fp, "from": prev_map[fp].severity, "to": curr_map[fp].severity, "title": curr_map[fp].title})

    def pack(fp: str, source: dict[str, Vulnerability]) -> dict:
        item = source[fp]
        return {
            "fingerprint": fp,
            "title": item.title,
            "severity": item.severity,
            "category": item.category,
            "vulnerability_id": item.id,
        }

    comparison = ScanComparison(
        website_id=website.id,
        previous_scan_id=previous.id,
        current_scan_id=current.id,
        new_findings=[pack(fp, curr_map) for fp in new_fps],
        resolved_findings=[pack(fp, prev_map) for fp in resolved_fps],
        changed_findings=changed,
        score_change=float((current.score or 0) - (previous.score or 0)),
    )
    db.add(comparison)
    db.commit()
    db.refresh(comparison)
    return comparison


def compare_and_alert(db: Session, website: Website, previous: Scan, current: Scan, user: User) -> ScanComparison:
    comparison = compare_scans(db, website, previous, current)
    settings = get_settings()
    prev_score = previous.score or 0
    curr_score = current.score or 0
    site_label = f"{website.name} ({website.domain})"

    for item in comparison.new_findings:
        vuln = db.query(Vulnerability).filter(Vulnerability.id == item["vulnerability_id"]).first()
        is_important = item["severity"] in {"critical", "high"}
        emit_alert(
            db,
            user,
            title=item["title"],
            message=f"New {item['severity']} finding on {site_label}: {item['title']}.",
            severity=item["severity"],
            alert_type="NEW_VULNERABILITY",
            website=website,
            vulnerability=vuln,
            fingerprint=f"new:{website.id}:{item['fingerprint']}",
            previous_score=prev_score,
            email=is_important,
        )
        if item["fingerprint"] == "tls:certificate_expiring":
            emit_alert(
                db,
                user,
                title=f"Certificate expiring on {website.name}",
                message=f"The TLS certificate for {site_label} expires soon.",
                severity="medium",
                alert_type="CERTIFICATE_EXPIRING",
                website=website,
                vulnerability=vuln,
                fingerprint=f"cert:{website.id}",
                previous_score=prev_score,
                email=True,
            )

    for item in comparison.resolved_findings:
        emit_alert(
            db,
            user,
            title=f"Resolved: {item['title']}",
            message=f"{item['title']} is no longer present on {site_label}.",
            severity="informational",
            alert_type="VULNERABILITY_RESOLVED",
            website=website,
            fingerprint=f"resolved:{website.id}:{item['fingerprint']}",
            previous_score=prev_score,
            email=False,
        )

    drop = prev_score - curr_score
    if drop >= settings.score_drop_alert_threshold:
        emit_alert(
            db,
            user,
            title=f"Score dropped on {website.name}",
            message=f"{site_label} score changed from {int(prev_score)} to {int(curr_score)} ({int(comparison.score_change)}).",
            severity="high" if drop >= 20 else "medium",
            alert_type="SECURITY_SCORE_DROP",
            website=website,
            fingerprint=f"drop:{website.id}:{current.id}",
            previous_score=prev_score,
            email=True,
        )

    if current.status == "unavailable":
        emit_alert(
            db,
            user,
            title=f"Monitoring failed for {website.name}",
            message=f"SecureSight could not reach {site_label}.",
            severity="medium",
            alert_type="MONITORING_FAILURE",
            website=website,
            fingerprint=f"fail:{website.id}:{current.id}",
            previous_score=prev_score,
            email=False,
        )

    log_event(
        logger,
        "monitoring event",
        website_id=website.id,
        new=len(comparison.new_findings),
        resolved=len(comparison.resolved_findings),
        score_change=comparison.score_change,
    )
    return comparison
