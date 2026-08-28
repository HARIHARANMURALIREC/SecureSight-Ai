from app.core.security import hash_password
from app.models import Scan, User, Vulnerability, Website
from app.models.user import new_id
from app.services.scan_service import attach_ai_fixes, serialize_scan
from tests.conftest import TestingSession


def test_attach_ai_fixes_stores_analysis(monkeypatch):
    from app.ai.fallback import AiStructuredResult

    monkeypatch.setattr(
        "app.ai.groq_client.analyze_finding",
        lambda finding, stack_hint=None: AiStructuredResult(
            summary="Missing header",
            impact="Browsers may sniff content types.",
            remediation="Set X-Content-Type-Options: nosniff",
            code_example="X-Content-Type-Options: nosniff",
            root_cause="Header not configured",
            verification_steps="Rescan after deploy",
            source="groq",
        ),
    )
    db = TestingSession()
    user = User(name="A", email=f"{new_id()}@ex.com", password_hash=hash_password("Password123"))
    db.add(user)
    db.commit()
    db.refresh(user)
    website = Website(user_id=user.id, url="https://example.com", domain="example.com", name="Ex")
    db.add(website)
    db.commit()
    db.refresh(website)
    scan = Scan(user_id=user.id, website_id=website.id, url=website.url, score=85, grade="Good", scan_type="quick", status="running")
    db.add(scan)
    db.commit()
    db.refresh(scan)
    db.add(
        Vulnerability(
            scan_id=scan.id,
            title="Missing X-Content-Type-Options",
            category="headers",
            severity="medium",
            description="Header absent",
            evidence="NOT FOUND",
            recommendation="Add nosniff",
            impact="MIME sniffing",
            fingerprint="header_missing:xcto",
            status="open",
        )
    )
    db.commit()
    attach_ai_fixes(db, scan)
    data = serialize_scan(scan, include_vulns=True)
    db.close()
    assert data["vulnerabilities"][0]["ai_analysis"]["source"] == "groq"
    assert "nosniff" in data["vulnerabilities"][0]["ai_analysis"]["remediation"]
