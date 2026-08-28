from app.ai.fallback import fallback_for_finding
from app.ai.groq_client import copilot_answer
from app.notifications.email import send_security_alert
from app.notifications.notification_service import emit_alert, should_email
from app.models import User, Website
from app.models.user import new_id
from tests.conftest import TestingSession, auth_header, client


def test_ai_fallback_without_key(monkeypatch):
    monkeypatch.setattr(
        "app.ai.groq_client.get_settings",
        lambda: type("S", (), {"groq_api_key": "", "groq_model": "openai/gpt-oss-20b", "groq_timeout_seconds": 30, "groq_api_url": "https://api.groq.com/openai/v1/chat/completions"})(),
    )
    result = fallback_for_finding("header_missing:csp", "Missing CSP", "Add CSP", "XSS impact")
    assert result.source == "fallback"
    assert "Content-Security-Policy" in result.code_example
    copilot = copilot_answer("Why is my score low?", "score=70 high Missing CSP")
    assert copilot.source == "fallback"
    assert copilot.fallback_notice


def test_retired_groq_model_is_skipped():
    from app.ai.groq_client import RETIRED_MODELS, _models_to_try

    settings = type("S", (), {"groq_model": "llama-3.3-70b-versatile"})()
    models = _models_to_try(settings)
    assert "llama-3.3-70b-versatile" in RETIRED_MODELS
    assert "llama-3.3-70b-versatile" not in models
    assert models[0] == "openai/gpt-oss-20b"


def test_email_failure_does_not_raise(monkeypatch):
    monkeypatch.setattr(
        "app.notifications.email.get_settings",
        lambda: type(
            "S",
            (),
            {
                "resend_api_key": "rk",
                "email_from": "a@b.c",
                "email_from_name": "SS",
                "email_reply_to": "",
                "email_force_to": "",
                "frontend_url": "http://x",
            },
        )(),
    )
    import app.notifications.email as email_mod

    class Boom:
        def __enter__(self):
            raise RuntimeError("network")

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(email_mod.httpx, "Client", lambda **kwargs: Boom())
    assert send_security_alert("a@b.c", "Site", "https://s", "high", "issue", 70, 90, "exp", "/x") is False


def test_alert_dedupe():
    db = TestingSession()
    user = User(name="A", email=f"{new_id()}@ex.com", password_hash="x")
    db.add(user)
    db.commit()
    db.refresh(user)
    website = Website(user_id=user.id, url="https://example.com", domain="example.com", name="Ex")
    db.add(website)
    db.commit()
    db.refresh(website)
    first = emit_alert(db, user, "New vulnerability detected", "msg", "high", "NEW_VULNERABILITY", website, fingerprint="new:x:csp")
    second = emit_alert(db, user, "New vulnerability detected", "msg", "high", "NEW_VULNERABILITY", website, fingerprint="new:x:csp")
    assert first is not None
    assert second is None
    emit_alert(db, user, "Vulnerability resolved", "fixed", "informational", "VULNERABILITY_RESOLVED", website, fingerprint="resolved:x:csp")
    third = emit_alert(db, user, "New vulnerability detected", "msg", "high", "NEW_VULNERABILITY", website, fingerprint="new:x:csp")
    assert third is not None
    db.close()


def test_should_email_respects_prefs():
    user = User(name="A", email="a@b.c", password_hash="x", email_notifications=False)
    assert should_email(user, "high", "NEW_VULNERABILITY") is False
    user.email_notifications = True
    user.high_severity_alerts = False
    assert should_email(user, "high", "NEW_VULNERABILITY") is False


def test_authorization_blocks_other_users_websites():
    from app.core.security import hash_password

    db = TestingSession()
    owner = User(name="Alpha", email="owner-idor@example.com", password_hash=hash_password("Password123"))
    other = User(name="Beta", email="other-idor@example.com", password_hash=hash_password("Password123"))
    db.add_all([owner, other])
    db.commit()
    db.refresh(owner)
    db.refresh(other)
    site = Website(user_id=owner.id, url="https://example.com", domain="example.com", name="Owner site")
    db.add(site)
    db.commit()
    db.refresh(site)
    site_id = site.id
    db.close()
    headers_b = auth_header("other-idor@example.com", "Password123", "Beta")
    blocked = client.get(f"/api/websites/{site_id}", headers=headers_b)
    assert blocked.status_code == 403
    headers_a = auth_header("owner-idor@example.com", "Password123", "Alpha")
    allowed = client.get(f"/api/websites/{site_id}", headers=headers_a)
    assert allowed.status_code == 200

