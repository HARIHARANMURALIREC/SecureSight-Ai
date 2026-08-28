from app.db.session import SessionLocal
from app.models import Scan, ScanComparison, User, Vulnerability, Website
from app.models.user import new_id, utcnow
from app.services.comparison_service import compare_scans
from tests.conftest import TestingSession


def _scan(db, user, website, fps: list[tuple[str, str]], score: int) -> Scan:
    scan = Scan(user_id=user.id, website_id=website.id, url=website.url, score=score, grade="Good", scan_type="scheduled", status="completed")
    db.add(scan)
    db.commit()
    db.refresh(scan)
    for fp, sev in fps:
        db.add(
            Vulnerability(
                scan_id=scan.id,
                title=fp,
                category="headers",
                severity=sev,
                description="d",
                evidence="e",
                recommendation="r",
                impact="i",
                fingerprint=fp,
                status="open",
            )
        )
    db.commit()
    return scan


def test_change_detection_new_and_resolved():
    db = TestingSession()
    user = User(name="A", email=f"{new_id()}@ex.com", password_hash="x")
    db.add(user)
    db.commit()
    db.refresh(user)
    website = Website(user_id=user.id, url="https://example.com", domain="example.com", name="Ex")
    db.add(website)
    db.commit()
    db.refresh(website)
    prev = _scan(db, user, website, [("header_missing:csp", "high")], 85)
    curr = _scan(db, user, website, [("tls:certificate_expiring", "medium")], 92)
    comparison = compare_scans(db, website, prev, curr)
    assert comparison.new_findings[0]["fingerprint"] == "tls:certificate_expiring"
    assert comparison.resolved_findings[0]["fingerprint"] == "header_missing:csp"
    assert comparison.score_change == 7
    db.close()


def test_delete_website_with_comparisons():
    from app.core.security import hash_password
    from tests.conftest import auth_header, client

    email = f"{new_id()}@ex.com"
    db = TestingSession()
    user = User(name="Del", email=email, password_hash=hash_password("Password123"))
    db.add(user)
    db.commit()
    db.refresh(user)
    website = Website(user_id=user.id, url="https://example.com", domain="example.com", name="Ex")
    db.add(website)
    db.commit()
    db.refresh(website)
    prev = _scan(db, user, website, [("header_missing:csp", "high")], 85)
    curr = _scan(db, user, website, [("tls:certificate_expiring", "medium")], 92)
    compare_scans(db, website, prev, curr)
    website_id = website.id
    db.close()

    headers = auth_header(email, "Password123", "Del")
    res = client.delete(f"/api/websites/{website_id}", headers=headers)
    assert res.status_code == 204

    db = TestingSession()
    assert db.query(Website).filter(Website.id == website_id).first() is None
    assert db.query(ScanComparison).filter(ScanComparison.website_id == website_id).count() == 0
    db.close()
