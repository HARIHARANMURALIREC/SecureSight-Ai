"""Digest and open-issue nudge emails for the monitoring worker."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.models import Alert, Scan, User, Vulnerability, Website
from app.notifications.email import send_digest_email, send_nudge_email
from app.notifications.notification_service import emit_alert

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def process_digests(db: Session) -> int:
    sent = 0
    now = datetime.now(timezone.utc)
    users = db.query(User).filter(User.digest_emails.is_(True), User.email_notifications.is_(True)).all()
    for user in users:
        freq = (user.digest_frequency or "weekly").lower()
        if freq == "off":
            continue
        interval = timedelta(days=1) if freq == "daily" else timedelta(days=7)
        if user.last_digest_at and user.last_digest_at.replace(tzinfo=timezone.utc) > now - interval:
            continue
        payload = _digest_payload(db, user)
        if not payload["has_content"]:
            user.last_digest_at = now
            db.add(user)
            continue
        ok = send_digest_email(
            to_email=user.email,
            user_name=user.name,
            frequency=freq,
            average_score=payload["average_score"],
            open_high=payload["open_high"],
            open_total=payload["open_total"],
            tls_lines=payload["tls_lines"],
            top_issues=payload["top_issues"],
            improved=payload["improved"],
        )
        if ok:
            sent += 1
            user.last_digest_at = now
            db.add(user)
            emit_alert(
                db,
                user,
                title=f"{freq.title()} security digest sent",
                message=f"Summary: {payload['open_total']} open issues · avg score {payload['average_score'] or 'n/a'}.",
                severity="informational",
                alert_type="DIGEST_SENT",
                fingerprint=f"digest:{user.id}:{now.date().isoformat()}",
                email=False,
            )
    db.commit()
    return sent


def process_nudges(db: Session) -> int:
    sent = 0
    now = datetime.now(timezone.utc)
    users = db.query(User).filter(User.nudge_emails.is_(True), User.email_notifications.is_(True)).all()
    for user in users:
        open_vulns = _open_high_vulns_for_user(db, user.id)
        for vuln, website, age_days in open_vulns:
            bucket = None
            if age_days >= 7:
                bucket = 7
            elif age_days >= 3:
                bucket = 3
            if not bucket:
                continue
            fingerprint = f"nudge:{vuln.id}:{bucket}"
            existing = (
                db.query(Alert)
                .filter(Alert.user_id == user.id, Alert.fingerprint == fingerprint)
                .first()
            )
            if existing:
                continue
            site_name = website.name if website else "Your site"
            message = (
                f"{vuln.title} has been open for {age_days} days on {site_name}. "
                f"Severity: {vuln.severity}. SecureSight can walk you through the fix."
            )
            alert = emit_alert(
                db,
                user,
                title=f"Still open: {vuln.title}",
                message=message,
                severity=vuln.severity,
                alert_type="ISSUE_NUDGE",
                website=website,
                vulnerability=vuln,
                fingerprint=fingerprint,
                email=False,
            )
            ok = send_nudge_email(
                to_email=user.email,
                website_name=site_name,
                issue=vuln.title,
                severity=vuln.severity,
                age_days=age_days,
                explanation=vuln.recommendation,
                details_path=f"/vulnerabilities/{vuln.id}",
                coach_path=f"/coach?scan_id={vuln.scan_id}",
            )
            if alert and ok:
                alert.email_sent = True
                db.add(alert)
                sent += 1
    db.commit()
    return sent


def _digest_payload(db: Session, user: User) -> dict:
    websites = db.query(Website).filter(Website.user_id == user.id).all()
    scores = [w.current_score for w in websites if w.current_score is not None]
    average = round(sum(scores) / len(scores), 1) if scores else None
    open_vulns = _latest_open_vulns(db, user.id)
    open_high = len([v for v in open_vulns if v.severity in {"critical", "high"}])
    tls_lines = []
    for w in websites:
        if w.tls_days_remaining is None:
            continue
        label = "expired" if w.tls_days_remaining < 0 else f"{w.tls_days_remaining}d"
        tls_lines.append(f"{w.name}: TLS {label}")
    top_issues = [f"{v.severity.upper()}: {v.title}" for v in open_vulns[:5]]
    improved = []
    for w in websites[:6]:
        if w.status == "healthy" or (w.current_score is not None and w.current_score >= 85):
            improved.append(f"{w.name} looks healthy (score {w.current_score})")
    return {
        "has_content": bool(websites or open_vulns),
        "average_score": average,
        "open_high": open_high,
        "open_total": len(open_vulns),
        "tls_lines": tls_lines[:6],
        "top_issues": top_issues,
        "improved": improved[:4],
    }


def _latest_open_vulns(db: Session, user_id: str) -> list[Vulnerability]:
    websites = db.query(Website).filter(Website.user_id == user_id).all()
    found: list[Vulnerability] = []
    for website in websites:
        latest = (
            db.query(Scan)
            .filter(Scan.website_id == website.id)
            .order_by(Scan.started_at.desc())
            .first()
        )
        if not latest:
            continue
        for vuln in db.query(Vulnerability).filter(Vulnerability.scan_id == latest.id, Vulnerability.status == "open"):
            found.append(vuln)
    found.sort(key=lambda v: (SEVERITY_RANK.get(v.severity, 9), v.title))
    return found


def _open_high_vulns_for_user(db: Session, user_id: str) -> list[tuple[Vulnerability, Website | None, int]]:
    now = datetime.now(timezone.utc)
    out: list[tuple[Vulnerability, Website | None, int]] = []
    for vuln in _latest_open_vulns(db, user_id):
        if vuln.severity not in {"critical", "high"}:
            continue
        created = vuln.created_at
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        age = max(0, (now - created).days)
        scan = db.query(Scan).filter(Scan.id == vuln.scan_id).first()
        website = db.query(Website).filter(Website.id == scan.website_id).first() if scan and scan.website_id else None
        out.append((vuln, website, age))
    return out
