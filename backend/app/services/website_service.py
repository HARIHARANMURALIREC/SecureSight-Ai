from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.orm import Session

from app.core.exceptions import ForbiddenError, NotFoundError
from app.models import Alert, Scan, ScanComparison, User, Vulnerability, Website
from app.scanners.ssrf import validate_scan_target
from app.services.auth_service import domain_from_url

ALLOWED_INTERVALS = {5, 15, 60, 360, 1440}


def get_owned_website(db: Session, user: User, website_id: str) -> Website:
    website = db.query(Website).filter(Website.id == website_id).first()
    if not website:
        raise NotFoundError("Website not found.")
    if website.user_id != user.id:
        raise ForbiddenError()
    return website


def list_websites(db: Session, user: User) -> list[Website]:
    return db.query(Website).filter(Website.user_id == user.id).order_by(Website.created_at.desc()).all()


def create_website(
    db: Session,
    user: User,
    name: str,
    url: str,
    monitoring_enabled: bool,
    interval: int,
    notify_on_critical: bool = True,
) -> Website:
    normalized = validate_scan_target(url)
    interval = interval if interval in ALLOWED_INTERVALS else 60
    host = domain_from_url(normalized)
    website = Website(
        user_id=user.id,
        url=normalized,
        domain=host,
        name=name.strip(),
        monitoring_enabled=monitoring_enabled,
        monitoring_interval=interval,
        notify_on_critical=notify_on_critical,
        status="scanning" if monitoring_enabled else "attention",
        next_scan_at=datetime.now(timezone.utc) if monitoring_enabled else None,
        demo_key=_demo_key_for_host(host),
    )
    db.add(website)
    db.commit()
    db.refresh(website)
    return website


def update_website(db: Session, website: Website, **fields) -> Website:
    if "name" in fields and fields["name"]:
        website.name = fields["name"].strip()
    if "monitoring_interval" in fields and fields["monitoring_interval"] is not None:
        interval = fields["monitoring_interval"]
        website.monitoring_interval = interval if interval in ALLOWED_INTERVALS else website.monitoring_interval
    if "monitoring_enabled" in fields and fields["monitoring_enabled"] is not None:
        website.monitoring_enabled = fields["monitoring_enabled"]
        if website.monitoring_enabled:
            website.next_scan_at = datetime.now(timezone.utc)
        else:
            website.next_scan_at = None
    db.add(website)
    db.commit()
    db.refresh(website)
    return website


def delete_website(db: Session, website: Website) -> None:
    website_id = website.id
    # Bulk SQL so SQLAlchemy does not try to NULL scan_comparisons.website_id
    # (that column is NOT NULL and caused HTTP 500s on Remove Website).
    db.query(ScanComparison).filter(ScanComparison.website_id == website_id).delete(synchronize_session=False)
    db.query(Alert).filter(Alert.website_id == website_id).update(
        {Alert.website_id: None}, synchronize_session=False
    )
    db.query(Scan).filter(Scan.website_id == website_id).update(
        {Scan.website_id: None}, synchronize_session=False
    )
    db.query(Website).filter(Website.id == website_id).delete(synchronize_session=False)
    db.commit()


def website_issue_counts(db: Session, website: Website) -> tuple[int, int]:
    latest = (
        db.query(Scan)
        .filter(Scan.website_id == website.id, Scan.status != "running")
        .order_by(Scan.started_at.desc())
        .first()
    )
    if not latest:
        return 0, 0
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == latest.id).all()
    open_n = len([v for v in vulns if v.status == "open"])
    resolved_n = len([v for v in vulns if v.status == "resolved"])
    return open_n, resolved_n


def serialize_website(db: Session, website: Website) -> dict:
    open_n, resolved_n = website_issue_counts(db, website)
    return {
        "id": website.id,
        "user_id": website.user_id,
        "url": website.url,
        "domain": website.domain,
        "name": website.name,
        "monitoring_enabled": website.monitoring_enabled,
        "monitoring_interval": website.monitoring_interval,
        "notify_on_critical": website.notify_on_critical,
        "last_scan_at": website.last_scan_at,
        "next_scan_at": website.next_scan_at,
        "current_score": website.current_score,
        "status": website.status,
        "demo_key": website.demo_key,
        "tls_expires_at": website.tls_expires_at,
        "tls_days_remaining": website.tls_days_remaining,
        "last_uptime_ok": website.last_uptime_ok,
        "stack_hints": website.stack_hints,
        "created_at": website.created_at,
        "updated_at": website.updated_at,
        "open_issues": open_n,
        "resolved_issues": resolved_n,
    }


def _demo_key_for_host(host: str) -> Optional[str]:
    from app.core.config import get_settings

    settings = get_settings()
    if settings.is_demo_enabled and host == settings.demo_hostname.lower():
        return "baseline"
    return None
