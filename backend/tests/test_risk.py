from app.scanners.risk_engine import calculate_score, dedupe_findings, grade_for_score
from app.scanners.types import Finding


def _f(fp: str, severity: str) -> Finding:
    return Finding(
        title=fp,
        category="headers",
        severity=severity,
        description="d",
        evidence="e",
        recommendation="r",
        impact="i",
        fingerprint=fp,
    )


def test_score_subtracts_by_severity_not_count_duplicates():
    findings = [_f("header_missing:csp", "high"), _f("header_missing:csp", "high"), _f("header_missing:hsts", "medium")]
    unique = dedupe_findings(findings)
    assert len(unique) == 2
    score, grade = calculate_score(findings)
    assert score == 100 - 15 - 8
    assert grade == "Good"


def test_clamp_and_grades():
    assert grade_for_score(95) == "Excellent"
    assert grade_for_score(80) == "Good"
    assert grade_for_score(60) == "Needs Attention"
    assert grade_for_score(30) == "Poor"
    assert grade_for_score(10) == "Critical"
    many = [_f(f"x{i}", "critical") for i in range(10)]
    score, _ = calculate_score(many)
    assert score == 0
