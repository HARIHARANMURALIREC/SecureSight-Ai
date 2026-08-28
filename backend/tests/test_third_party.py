from app.models import Scan, User, Website
from app.models.user import new_id
from app.scanners.third_party import calculate_inherited_risk, extract_third_party_resources
from app.scanners.types import FetchResult, TlsInfo
from app.services.third_party_service import assess_third_party_for_scan
from tests.conftest import TestingSession


def test_extracts_and_categorizes_external_resources():
    fetch = FetchResult(
        requested_url="https://shop.example.com",
        final_url="https://shop.example.com/",
        scheme="https",
        host="shop.example.com",
        body_snippet="""
            <script src="/app.js"></script>
            <script src="https://www.googletagmanager.com/gtm.js"></script>
            <link rel="stylesheet" href="https://fonts.googleapis.com/css?family=Inter">
            <iframe src="https://widget.intercom.io/frame"></iframe>
        """,
    )

    resources = extract_third_party_resources(fetch)

    assert [resource.domain for resource in resources] == [
        "fonts.googleapis.com",
        "googletagmanager.com",
        "intercom.io",
    ]
    assert resources[0].category == "cdn_font"
    assert resources[1].category == "analytics"
    assert resources[2].category == "chat_support"


def test_inherited_risk_score_uses_posture_and_category_weights():
    result = calculate_inherited_risk(
        [
            {
                "domain": "secure-analytics.example",
                "category": "analytics",
                "risk_level": "low",
                "assessed": True,
                "https_enforced": True,
                "tls_valid": True,
                "hsts_present": True,
                "breach_flag": None,
            },
            {
                "domain": "payment.example",
                "category": "payment",
                "risk_level": "critical",
                "assessed": True,
                "https_enforced": False,
                "tls_valid": False,
                "hsts_present": False,
                "breach_flag": True,
            },
        ]
    )

    assert result["inherited_risk_score"] == 0
    assert result["risk_level"] == "critical"
    assert len(result["breakdown"]["contributions"]) == 2


def test_shared_vendor_cache_is_reused(monkeypatch):
    db = TestingSession()
    user = User(name="Vendor Cache", email=f"{new_id()}@example.com", password_hash="x")
    website_one = Website(
        user=user,
        url="https://one.example.com",
        domain="one.example.com",
        name="One",
        monitoring_enabled=True,
        monitoring_interval=60,
    )
    website_two = Website(
        user=user,
        url="https://two.example.com",
        domain="two.example.com",
        name="Two",
        monitoring_enabled=True,
        monitoring_interval=60,
    )
    db.add_all([user, website_one, website_two])
    db.commit()

    page = FetchResult(
        requested_url="https://one.example.com",
        final_url="https://one.example.com/",
        scheme="https",
        host="one.example.com",
        body_snippet='<script src="https://cdn.vendor.com/sdk.js"></script>',
    )
    calls = {"fetch": 0, "tls": 0}

    def fake_fetch(url):
        calls["fetch"] += 1
        return FetchResult(
            requested_url=url,
            final_url="https://cdn.vendor.com/",
            scheme="https",
            host="cdn.vendor.com",
            status_code=200,
            headers={"strict-transport-security": "max-age=31536000"},
        )

    def fake_tls(url):
        calls["tls"] += 1
        return TlsInfo(enabled=True, valid=True)

    monkeypatch.setattr("app.services.third_party_service.fetch_url", fake_fetch)
    monkeypatch.setattr("app.services.third_party_service.inspect_tls", fake_tls)

    scan_one = Scan(user_id=user.id, website_id=website_one.id, url=website_one.url, status="completed", score=80)
    db.add(scan_one)
    db.commit()
    assess_third_party_for_scan(db, scan_one, page)

    page.host = "two.example.com"
    page.requested_url = "https://two.example.com"
    page.final_url = "https://two.example.com/"
    scan_two = Scan(user_id=user.id, website_id=website_two.id, url=website_two.url, status="completed", score=80)
    db.add(scan_two)
    db.commit()
    assess_third_party_for_scan(db, scan_two, page)

    assert calls == {"fetch": 2, "tls": 1}
    db.close()
