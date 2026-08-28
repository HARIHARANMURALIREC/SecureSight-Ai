from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlparse

from sqlalchemy.orm import Session, object_session

from app.core.config import get_settings
from app.core.exceptions import AppError, ForbiddenError, NotFoundError
from app.core.logging import log_event
from app.models import AiAnalysis, Scan, User, Vulnerability, Website
from app.notifications.email import send_scan_complete_email
from app.scanners.orchestrator import run_scan
from app.scanners.risk_engine import website_status_from_score
from app.scanners.ssrf import validate_scan_target
from app.services.comparison_service import compare_and_alert

logger = logging.getLogger(__name__)


def get_owned_scan(db: Session, user: User, scan_id: str) -> Scan:
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise NotFoundError("Scan not found.")
    if scan.user_id != user.id:
        raise ForbiddenError()
    return scan


def serialize_ai_analysis(row: Optional[AiAnalysis]) -> Optional[dict]:
    if not row:
        return None
    notice = (
        "AI analysis temporarily unavailable. Showing standard remediation guidance."
        if row.source == "fallback"
        else None
    )
    return {
        "id": row.id,
        "vulnerability_id": row.vulnerability_id,
        "scan_id": row.scan_id,
        "explanation": row.explanation,
        "impact": row.impact,
        "remediation": row.remediation,
        "code_example": row.code_example,
        "summary": row.summary,
        "root_cause": row.root_cause,
        "verification_steps": row.verification_steps,
        "source": row.source,
        "generated_at": row.generated_at,
        "fallback_notice": notice,
    }


def serialize_vulnerability(vuln: Vulnerability, analysis: Optional[AiAnalysis] = None) -> dict:
    return {
        "id": vuln.id,
        "scan_id": vuln.scan_id,
        "title": vuln.title,
        "category": vuln.category,
        "severity": vuln.severity,
        "description": vuln.description,
        "evidence": vuln.evidence,
        "recommendation": vuln.recommendation,
        "impact": vuln.impact,
        "affected_component": vuln.affected_component,
        "fingerprint": vuln.fingerprint,
        "status": vuln.status,
        "created_at": vuln.created_at,
        "ai_analysis": serialize_ai_analysis(analysis),
    }


def serialize_scan(scan: Scan, include_vulns: bool = False) -> dict:
    vulns = list(scan.vulnerabilities or [])
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for item in vulns:
        counts[item.severity] = counts.get(item.severity, 0) + 1
    analyses: dict[str, AiAnalysis] = {}
    if include_vulns and vulns:
        db = object_session(scan)
        if db is not None:
            rows = (
                db.query(AiAnalysis)
                .filter(AiAnalysis.scan_id == scan.id)
                .order_by(AiAnalysis.generated_at.desc())
                .all()
            )
            for row in rows:
                if row.vulnerability_id and row.vulnerability_id not in analyses:
                    analyses[row.vulnerability_id] = row
    data = {
        "id": scan.id,
        "website_id": scan.website_id,
        "user_id": scan.user_id,
        "url": scan.url,
        "score": scan.score,
        "grade": scan.grade,
        "scan_type": scan.scan_type,
        "started_at": scan.started_at,
        "completed_at": scan.completed_at,
        "status": scan.status,
        "scanner_version": scan.scanner_version,
        "progress_step": scan.progress_step,
        "progress_message": scan.progress_message,
        "error_message": scan.error_message,
        "vulnerability_count": len(vulns),
        "severity_counts": counts,
        "vulnerabilities": [serialize_vulnerability(v, analyses.get(v.id)) for v in vulns] if include_vulns else [],
    }
    return data


def attach_ai_fixes(db: Session, scan: Scan) -> None:
    from app.ai.groq_client import analyze_finding

    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    if not vulns:
        return
    scan.progress_step = 10
    scan.progress_message = "Writing AI fixes"
    db.add(scan)
    db.commit()
    for index, vuln in enumerate(vulns, start=1):
        scan.progress_message = f"Writing AI fix {index}/{len(vulns)}"
        db.add(scan)
        db.commit()
        try:
            result = analyze_finding(
                {
                    "title": vuln.title,
                    "severity": vuln.severity,
                    "category": vuln.category,
                    "description": vuln.description,
                    "evidence": vuln.evidence,
                    "impact": vuln.impact,
                    "recommendation": vuln.recommendation,
                    "affected_component": vuln.affected_component,
                    "fingerprint": vuln.fingerprint,
                }
            )
            db.add(
                AiAnalysis(
                    vulnerability_id=vuln.id,
                    scan_id=scan.id,
                    explanation=result.summary,
                    impact=result.impact,
                    remediation=result.remediation,
                    code_example=result.code_example,
                    summary=result.summary,
                    root_cause=result.root_cause,
                    verification_steps=result.verification_steps,
                    source=result.source,
                )
            )
            db.commit()
        except Exception:
            db.rollback()
            logger.exception("ai fix failed for scan %s finding %s", scan.id, vuln.id)
            scan = db.query(Scan).filter(Scan.id == scan.id).first() or scan


def create_scan_record(
    db: Session,
    user: User,
    url: str,
    scan_type: str,
    website: Optional[Website] = None,
) -> Scan:
    settings = get_settings()
    normalized = validate_scan_target(url)
    scan = Scan(
        website_id=website.id if website else None,
        user_id=user.id,
        url=normalized,
        scan_type=scan_type,
        status="running",
        scanner_version=settings.scanner_version,
        progress_step=0,
        progress_message="Initializing scanner",
        started_at=datetime.now(timezone.utc),
    )
    db.add(scan)
    if website:
        website.status = "scanning"
        db.add(website)
    db.commit()
    db.refresh(scan)
    log_event(logger, "scan started", scan_id=scan.id, scan_type=scan_type, host=urlparse(normalized).hostname)
    return scan


def execute_scan(db: Session, scan_id: str) -> Scan:
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise NotFoundError("Scan not found.")
    website = db.query(Website).filter(Website.id == scan.website_id).first() if scan.website_id else None
    demo_state = website.demo_key if website and website.demo_key else None

    def progress(step: int, message: str) -> None:
        scan.progress_step = step
        scan.progress_message = message
        db.add(scan)
        db.commit()

    try:
        outcome = run_scan(scan.url, demo_state=demo_state, progress=progress)
    except AppError as exc:
        scan.status = "failed"
        scan.error_message = exc.message
        scan.completed_at = datetime.now(timezone.utc)
        scan.progress_message = "Scan failed"
        db.add(scan)
        db.commit()
        log_event(logger, "scan failed", scan_id=scan.id, code=exc.code)
        return scan
    except Exception:
        scan.status = "failed"
        scan.error_message = "The scanner encountered an unexpected error."
        scan.completed_at = datetime.now(timezone.utc)
        scan.progress_message = "Scan failed"
        db.add(scan)
        db.commit()
        log_event(logger, "scan failed", scan_id=scan.id, code="internal")
        return scan

    scan.score = outcome.score
    scan.grade = outcome.grade
    final_status = (
        "completed"
        if outcome.target_status in {"completed", "restricted", "rate_limited", "server_error", "completed_with_errors"}
        else outcome.target_status
    )
    if outcome.target_status == "unavailable":
        final_status = "unavailable"
    scan.error_message = outcome.error_message
    scan.progress_step = max(scan.progress_step or 0, 9)
    scan.progress_message = "Calculating risk"
    db.add(scan)
    db.flush()

    for finding in outcome.findings:
        db.add(
            Vulnerability(
                scan_id=scan.id,
                title=finding.title,
                category=finding.category,
                severity=finding.severity,
                description=finding.description,
                evidence=finding.evidence,
                recommendation=finding.recommendation,
                impact=finding.impact,
                affected_component=finding.affected_component,
                fingerprint=finding.fingerprint,
                status="open",
            )
        )
    db.commit()
    db.refresh(scan)
    if final_status != "unavailable" and outcome.findings:
        attach_ai_fixes(db, scan)

    scan.status = final_status
    scan.completed_at = datetime.now(timezone.utc)
    scan.progress_step = 11
    scan.progress_message = "Scan complete"
    db.add(scan)
    db.commit()
    db.refresh(scan)

    if website:
        previous = (
            db.query(Scan)
            .filter(
                Scan.website_id == website.id,
                Scan.id != scan.id,
                Scan.status.in_(["completed", "unavailable", "restricted", "rate_limited", "server_error", "completed_with_errors"]),
            )
            .order_by(Scan.completed_at.desc())
            .first()
        )
        website.current_score = scan.score
        website.last_scan_at = scan.completed_at
        website.status = website_status_from_score(
            int(scan.score) if scan.score is not None else None,
            unavailable=scan.status == "unavailable",
        )
        website.last_uptime_ok = scan.status != "unavailable"
        extras = outcome.extras or {}
        if extras.get("tls_expires_at"):
            try:
                website.tls_expires_at = datetime.fromisoformat(str(extras["tls_expires_at"]).replace("Z", "+00:00"))
            except ValueError:
                pass
        if extras.get("tls_days_remaining") is not None:
            website.tls_days_remaining = int(extras["tls_days_remaining"])
        hints = extras.get("stack_hints") or []
        if isinstance(hints, list):
            website.stack_hints = ",".join(hints)[:240]
        if website.monitoring_enabled:
            website.next_scan_at = datetime.now(timezone.utc) + timedelta(minutes=website.monitoring_interval or 60)
        db.add(website)
        db.commit()
        if previous and scan.user_id:
            user = db.query(User).filter(User.id == scan.user_id).first()
            if user:
                compare_and_alert(db, website, previous, scan, user)

        try:
            from app.services.third_party_service import assess_third_party_for_scan

            assess_third_party_for_scan(db, scan, outcome.fetch) if outcome.fetch else None
        except Exception:
            db.rollback()
            logger.exception("third-party risk assessment failed for scan %s", scan.id)
            from app.services.third_party_service import record_unavailable

            refreshed_scan = db.query(Scan).filter(Scan.id == scan.id).first() or scan
            record_unavailable(db, refreshed_scan)

    _maybe_send_scan_complete_email(db, scan)
    log_event(logger, "scan completed", scan_id=scan.id, score=scan.score, status=scan.status)
    return scan


def _maybe_send_scan_complete_email(db: Session, scan: Scan) -> None:
    if not scan.user_id or scan.status == "running":
        return
    user = db.query(User).filter(User.id == scan.user_id).first()
    if not user or not getattr(user, "email_notifications", True) or not getattr(user, "scan_complete_emails", True):
        return
    if scan.scan_type == "scheduled":
        # Monitoring already emails on meaningful change; avoid noise on every interval.
        return
    vulns = sorted(
        [v for v in (scan.vulnerabilities or []) if v.status == "open"],
        key=lambda v: ({"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}.get(v.severity, 9), v.title),
    )
    top = [f"{v.severity.upper()}: {v.title}" for v in vulns[:3]]
    label = scan.url
    if scan.website_id:
        website = db.query(Website).filter(Website.id == scan.website_id).first()
        if website:
            label = website.name
    send_scan_complete_email(
        user.email,
        website_label=label,
        website_url=scan.url,
        score=scan.score,
        grade=scan.grade,
        top_issues=top,
        scan_path=f"/scans/{scan.id}",
        coach_path=f"/coach/{scan.id}",
    )


def run_scan_job(scan_id: str) -> None:
    from app.db import session as db_session

    db = db_session.SessionLocal()
    try:
        execute_scan(db, scan_id)
    except Exception:
        logger.exception("background scan failed")
    finally:
        db.close()

