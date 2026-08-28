from datetime import datetime, timezone

from app.models import Scan, User
from app.models.user import new_id
from app.notifications.in_app import create_alert
from app.services.coach_service import _steps_from_remediation, build_coach_session
from tests.conftest import TestingSession, auth_header, client


def test_steps_from_remediation_parses_numbered_list():
    class V:
        description = "desc"
        recommendation = "rec"

    steps = _steps_from_remediation("1. Read the finding\n2. Apply the header\n3. Rescan", V())
    assert len(steps) >= 3
    assert "Read the finding" in steps[0]["body"]


def test_build_coach_session_no_open_findings():
    db = TestingSession()
    user = User(name="Coach", email=f"{new_id()}@ex.com", password_hash="x")
    db.add(user)
    db.commit()
    db.refresh(user)
    scan = Scan(
        id=new_id(),
        user_id=user.id,
        url="https://example.com",
        scan_type="quick",
        status="completed",
        score=100,
        grade="A",
        scanner_version="1.0.0",
        progress_step=11,
        progress_message="done",
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
    )
    db.add(scan)
    db.commit()
    session = build_coach_session(db, user, scan.id)
    assert session["open_count"] == 0
    assert session["priority_vulnerability_id"] is None
    db.close()


def test_alert_action_api():
    headers = auth_header(email=f"inbox-{new_id()[:8]}@example.com")
    # Seed an alert via emit path indirectly: create through DB
    db = TestingSession()
    from app.models import User as U

    me = client.get("/api/auth/me", headers=headers).json()
    user = db.query(U).filter(U.id == me["id"]).first()
    alert = create_alert(db, user, "Inbox test", "Please acknowledge", "high", "NEW_VULNERABILITY", fingerprint=f"inbox:{new_id()}")
    assert alert is not None
    alert_id = alert.id
    db.close()

    res = client.patch(f"/api/notifications/{alert_id}/action", headers=headers, json={"action": "acknowledge"})
    assert res.status_code == 200
    assert res.json()["action_status"] == "acknowledged"

    res = client.patch(f"/api/notifications/{alert_id}/action", headers=headers, json={"action": "snooze", "snooze_hours": 24})
    assert res.status_code == 200
    assert res.json()["action_status"] == "snoozed"

    listed = client.get("/api/notifications", headers=headers).json()
    assert all(a["id"] != alert_id for a in listed)


def test_settings_comms_prefs():
    headers = auth_header(email=f"prefs-{new_id()[:8]}@example.com")
    res = client.patch(
        "/api/auth/me/settings",
        headers=headers,
        json={"scan_complete_emails": False, "digest_frequency": "daily", "nudge_emails": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["scan_complete_emails"] is False
    assert body["digest_frequency"] == "daily"
    assert body["nudge_emails"] is True


def test_explain_simple_endpoint():
    headers = auth_header(email=f"eli5-{new_id()[:8]}@example.com")
    # No vulnerability yet — expect 404
    res = client.post("/api/ai/explain-simple", headers=headers, json={"vulnerability_id": new_id()})
    assert res.status_code == 404
