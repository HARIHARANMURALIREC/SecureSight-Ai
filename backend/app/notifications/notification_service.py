from __future__ import annotations

import logging
from typing import Optional

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import Alert, User, Vulnerability, Website
from app.notifications.email import send_security_alert
from app.notifications.in_app import create_alert

logger = logging.getLogger(__name__)


def should_email(
    user: User,
    severity: str,
    alert_type: str,
    website: Optional[Website] = None,
) -> bool:
    if not user.email_notifications:
        return False
    if website and severity in {"critical", "high"} and not website.notify_on_critical:
        return False
    if alert_type == "CERTIFICATE_EXPIRING":
        return user.certificate_alerts
    if severity in {"critical", "high"}:
        return user.high_severity_alerts
    if severity == "medium":
        return user.medium_severity_alerts
    return False


def emit_alert(
    db: Session,
    user: User,
    title: str,
    message: str,
    severity: str,
    alert_type: str,
    website: Optional[Website] = None,
    vulnerability: Optional[Vulnerability] = None,
    fingerprint: Optional[str] = None,
    previous_score: Optional[float] = None,
    email: bool = False,
) -> Optional[Alert]:
    alert = create_alert(
        db,
        user,
        title,
        message,
        severity,
        alert_type,
        website=website,
        vulnerability=vulnerability,
        fingerprint=fingerprint,
    )
    if not alert:
        return None
    if email and should_email(user, severity, alert_type, website):
        site_name = website.name if website else "Quick scan"
        site_url = website.url if website else ""
        if website and website.domain and website.domain not in site_name:
            site_name = f"{website.name} ({website.domain})"
        sent = send_security_alert(
            to_email=user.email,
            website_name=site_name,
            website_url=site_url,
            severity=severity,
            issue=title,
            current_score=website.current_score if website else None,
            previous_score=previous_score,
            explanation=message,
            details_path=f"/websites/{website.id}" if website else "/notifications",
            fix_path=f"/vulnerabilities/{vulnerability.id}" if vulnerability else None,
        )
        alert.email_sent = sent
        db.add(alert)
        db.commit()
        db.refresh(alert)
    return alert
