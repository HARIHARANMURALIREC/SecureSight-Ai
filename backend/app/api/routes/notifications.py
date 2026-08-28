from fastapi import APIRouter
from datetime import datetime, timedelta, timezone

from app.api.deps import CurrentUser, DbDep
from app.core.exceptions import ForbiddenError, NotFoundError
from app.models import Alert
from app.models.user import utcnow
from app.notifications.email import send_test_email
from app.schemas.misc import AlertActionRequest, AlertOut

router = APIRouter(prefix="/api/notifications", tags=["notifications"])


def _serialize(alert: Alert, website_name: str | None = None) -> dict:
    return {
        "id": alert.id,
        "user_id": alert.user_id,
        "website_id": alert.website_id,
        "vulnerability_id": alert.vulnerability_id,
        "title": alert.title,
        "message": alert.message,
        "severity": alert.severity,
        "alert_type": alert.alert_type,
        "is_read": alert.is_read,
        "email_sent": alert.email_sent,
        "action_status": getattr(alert, "action_status", None) or "open",
        "snoozed_until": getattr(alert, "snoozed_until", None),
        "actioned_at": getattr(alert, "actioned_at", None),
        "created_at": alert.created_at,
        "website_name": website_name,
    }


@router.get("", response_model=list[AlertOut])
def list_alerts(db: DbDep, user: CurrentUser):
    now = datetime.now(timezone.utc)
    rows = (
        db.query(Alert)
        .filter(Alert.user_id == user.id)
        .order_by(Alert.created_at.desc())
        .limit(80)
        .all()
    )
    visible = []
    for alert in rows:
        status = getattr(alert, "action_status", None) or "open"
        snoozed_until = getattr(alert, "snoozed_until", None)
        if status == "snoozed" and snoozed_until and snoozed_until.replace(tzinfo=timezone.utc) > now:
            continue
        if status == "snoozed" and (not snoozed_until or snoozed_until.replace(tzinfo=timezone.utc) <= now):
            alert.action_status = "open"
            alert.snoozed_until = None
            db.add(alert)
        visible.append(alert)
    db.commit()
    return [_serialize(a, a.website.name if a.website else None) for a in visible[:50]]


@router.patch("/{alert_id}/read", response_model=AlertOut)
def mark_read(alert_id: str, db: DbDep, user: CurrentUser):
    alert = _owned_alert(db, user, alert_id)
    alert.is_read = True
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return _serialize(alert, alert.website.name if alert.website else None)


@router.patch("/{alert_id}/action", response_model=AlertOut)
def set_action(alert_id: str, payload: AlertActionRequest, db: DbDep, user: CurrentUser):
    alert = _owned_alert(db, user, alert_id)
    now = utcnow()
    if payload.action == "acknowledge":
        alert.action_status = "acknowledged"
        alert.is_read = True
        alert.snoozed_until = None
    elif payload.action == "snooze":
        alert.action_status = "snoozed"
        alert.is_read = True
        alert.snoozed_until = now + timedelta(hours=payload.snooze_hours)
    elif payload.action == "fixing":
        alert.action_status = "fixing"
        alert.is_read = True
        alert.snoozed_until = None
    else:
        alert.action_status = "open"
        alert.snoozed_until = None
    alert.actioned_at = now
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return _serialize(alert, alert.website.name if alert.website else None)


@router.post("/test-email")
def test_email(user: CurrentUser):
    ok, message = send_test_email(user.email)
    return {"sent": ok, "message": message}


@router.post("/read-all", status_code=204)
def read_all(db: DbDep, user: CurrentUser):
    db.query(Alert).filter(Alert.user_id == user.id, Alert.is_read.is_(False)).update({Alert.is_read: True})
    db.commit()
    return None


def _owned_alert(db, user, alert_id: str) -> Alert:
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise NotFoundError("Notification not found.")
    if alert.user_id != user.id:
        raise ForbiddenError()
    return alert
