from __future__ import annotations

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AppError, NotFoundError
from app.models import User, Website
from app.scanners.demo_target import STATES
from app.services.scan_service import create_scan_record, execute_scan
from app.services.website_service import create_website


def ensure_demo_user(db: Session) -> User:
    settings = get_settings()
    user = db.query(User).filter(User.email == settings.demo_user_email).first()
    if user:
        return user
    from app.core.security import hash_password

    user = User(
        name="Demo Operator",
        email=settings.demo_user_email,
        password_hash=hash_password(settings.demo_user_password),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def ensure_demo_website(db: Session, user: User) -> Website:
    settings = get_settings()
    url = f"https://{settings.demo_hostname}"
    website = db.query(Website).filter(Website.user_id == user.id, Website.domain == settings.demo_hostname).first()
    if website:
        return website
    return create_website(db, user, "Demo Business", url, True, 5)


def simulate_security_change(db: Session, user: User, website_id: str | None = None, state: str | None = None) -> dict:
    settings = get_settings()
    if not settings.is_demo_enabled:
        raise AppError("Demo controls are disabled.", status_code=404, code="not_found")
    website = None
    if website_id:
        website = db.query(Website).filter(Website.id == website_id, Website.user_id == user.id).first()
    if not website:
        website = ensure_demo_website(db, user)
    current = website.demo_key or "baseline"
    if state and state in STATES:
        nxt = state
    else:
        nxt = {"baseline": "csp_removed", "csp_removed": "resolved"}.get(current, "csp_removed")
    website.demo_key = nxt
    website.monitoring_enabled = True
    db.add(website)
    db.commit()
    scan = create_scan_record(db, user, website.url, "scheduled", website)
    execute_scan(db, scan.id)
    return {"website_id": website.id, "demo_state": nxt, "scan_id": scan.id}
