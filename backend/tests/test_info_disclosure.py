from unittest.mock import MagicMock

from app.scanners.information_disclosure import scan_information_disclosure
from app.scanners.types import FetchResult


def test_powered_by_is_informational():
    fetch = FetchResult(
        requested_url="https://example.com",
        final_url="https://example.com/",
        scheme="https",
        host="example.com",
        powered_by="Express",
        headers={"x-powered-by": "Express"},
    )
    findings = scan_information_disclosure(fetch)
    assert findings[0].severity == "informational"
    assert "not a vulnerability" in findings[0].description.lower() or "not a vulnerability" in findings[0].impact.lower()
