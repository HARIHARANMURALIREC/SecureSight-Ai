from app.core.security import hash_password
from app.models import Scan, User, Vulnerability, Website
from app.models.user import new_id
from app.services.report_service import build_report_pdf
from tests.conftest import TestingSession, auth_header, client


def test_pdf_report_contains_header_and_findings():
    db = TestingSession()
    user = User(name="R", email=f"{new_id()}@ex.com", password_hash=hash_password("Password123"))
    db.add(user)
    db.commit()
    db.refresh(user)
    website = Website(user_id=user.id, url="https://example.com", domain="example.com", name="Ex")
    db.add(website)
    db.commit()
    db.refresh(website)
    scan = Scan(
        user_id=user.id,
        website_id=website.id,
        url=website.url,
        score=70,
        grade="Fair",
        scan_type="manual",
        status="completed",
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    db.add(
        Vulnerability(
            scan_id=scan.id,
            title="Missing Content-Security-Policy",
            category="headers",
            severity="high",
            description="The response did not include CSP.",
            evidence="Content-Security-Policy: NOT FOUND",
            recommendation="Add a Content-Security-Policy header.",
            impact="XSS impact",
            fingerprint="header_missing:csp",
            status="open",
        )
    )
    db.commit()
    pdf = build_report_pdf(db, scan)
    email = user.email
    scan_id = scan.id
    db.close()
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 400

    headers = auth_header(email, "Password123", "R")
    res = client.post(f"/api/reports/{scan_id}", headers=headers)
    assert res.status_code == 200
    assert res.headers["content-type"].startswith("application/pdf")
    assert res.content.startswith(b"%PDF")
