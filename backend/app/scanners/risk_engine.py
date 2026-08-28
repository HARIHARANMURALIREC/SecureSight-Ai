from __future__ import annotations

from app.core.config import get_settings
from app.scanners.types import Finding

GRADE_BANDS = (
    (90, "Excellent"),
    (75, "Good"),
    (50, "Needs Attention"),
    (25, "Poor"),
    (0, "Critical"),
)

WEIGHTS = {
    "critical": "score_critical",
    "high": "score_high",
    "medium": "score_medium",
    "low": "score_low",
    "informational": "score_info",
}


def normalize_severity(value: str) -> str:
    value = (value or "informational").lower().strip()
    if value in {"info"}:
        return "informational"
    if value not in WEIGHTS:
        return "informational"
    return value


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[str] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = finding.fingerprint or finding.title
        if key in seen:
            continue
        seen.add(key)
        finding.severity = normalize_severity(finding.severity)
        unique.append(finding)
    return unique


def calculate_score(findings: list[Finding]) -> tuple[int, str]:
    settings = get_settings()
    score = 100
    for finding in dedupe_findings(findings):
        attr = WEIGHTS[normalize_severity(finding.severity)]
        score -= int(getattr(settings, attr))
    score = max(0, min(100, score))
    return score, grade_for_score(score)


def grade_for_score(score: int) -> str:
    for threshold, label in GRADE_BANDS:
        if score >= threshold:
            return label
    return "Critical"


def website_status_from_score(score: int | None, scanning: bool = False, unavailable: bool = False) -> str:
    if scanning:
        return "scanning"
    if unavailable:
        return "unavailable"
    if score is None:
        return "attention"
    if score >= 90:
        return "secure"
    if score >= 50:
        return "attention"
    return "critical"
