from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.orm import Session

from app.models import Alert, User, Vulnerability, Website


def create_alert(
    db: Session,
    user: User,
    title: str,
    message: str,
    severity: str,
    alert_type: str,
    website: Optional[Website] = None,
    vulnerability: Optional[Vulnerability] = None,
    fingerprint: Optional[str] = None,
) -> Optional[Alert]:
    if not user.in_app_notifications and alert_type != "MONITORING_FAILURE":
        return None
    if fingerprint:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        existing = (
            db.query(Alert)
            .filter(
                Alert.user_id == user.id,
                Alert.fingerprint == fingerprint,
                Alert.alert_type == alert_type,
                Alert.created_at >= cutoff,
            )
            .order_by(Alert.created_at.desc())
            .first()
        )
        if existing and not _resolved_since(db, user.id, fingerprint, existing.created_at):
            return None
    alert = Alert(
        user_id=user.id,
        website_id=website.id if website else None,
        vulnerability_id=vulnerability.id if vulnerability else None,
        title=title,
        message=message,
        severity=severity,
        alert_type=alert_type,
        fingerprint=fingerprint,
        is_read=False,
        email_sent=False,
        action_status="open",
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def _resolved_since(db: Session, user_id: str, fingerprint: str, since: datetime) -> bool:
    """Allow re-alerting when the same finding was resolved after the last alert."""
    resolve_fp = None
    if fingerprint.startswith("new:"):
        resolve_fp = "resolved:" + fingerprint[len("new:") :]
    elif fingerprint.startswith("cert:"):
        # Certificate alerts share one fingerprint per website; a CSP-style resolve
        # uses resolved:{website_id}:tls:certificate_expiring.
        website_id = fingerprint.split(":", 1)[1]
        resolve_fp = f"resolved:{website_id}:tls:certificate_expiring"
    if not resolve_fp:
        return False
    return (
        db.query(Alert)
        .filter(
            Alert.user_id == user_id,
            Alert.fingerprint == resolve_fp,
            Alert.alert_type == "VULNERABILITY_RESOLVED",
            Alert.created_at > since,
        )
        .first()
        is not None
    )