"""Guided security coach sessions after a scan."""

from __future__ import annotations

import re
from typing import Optional

from sqlalchemy.orm import Session

from app.ai.groq_client import coach_plan
from app.core.exceptions import ForbiddenError, NotFoundError
from app.models import Scan, User, Vulnerability

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def build_coach_session(db: Session, user: User, scan_id: str) -> dict:
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise NotFoundError("Scan not found.")
    if scan.user_id != user.id:
        raise ForbiddenError()

    open_vulns = [v for v in (scan.vulnerabilities or []) if v.status == "open"]
    open_vulns.sort(key=lambda v: (SEVERITY_ORDER.get(v.severity, 9), v.title))
    priority: Optional[Vulnerability] = open_vulns[0] if open_vulns else None

    if not priority:
        return {
            "scan_id": scan.id,
            "score": scan.score,
            "grade": scan.grade,
            "open_count": 0,
            "priority_vulnerability_id": None,
            "priority_title": None,
            "priority_severity": None,
            "plain_intro": "Nice work — this scan has no open findings to coach through. Keep monitoring on so SecureSight can nudge you if something changes.",
            "steps": [
                {
                    "index": 0,
                    "title": "Keep monitoring on",
                    "body": "Enable monitoring on saved websites so certificate and configuration drift still get caught.",
                    "cta": "Open websites",
                }
            ],
            "source": "fallback",
            "fallback_notice": None,
        }

    summary_lines = [
        f"URL: {scan.url}",
        f"Score: {scan.score} ({scan.grade})",
        f"Open findings: {len(open_vulns)}",
    ]
    for vuln in open_vulns[:8]:
        summary_lines.append(f"- {vuln.severity} {vuln.title}")

    result = coach_plan(
        "\n".join(summary_lines),
        {
            "title": priority.title,
            "severity": priority.severity,
            "description": priority.description,
            "recommendation": priority.recommendation,
            "impact": priority.impact,
        },
    )
    steps = _steps_from_remediation(result.remediation, priority)
    if result.verification_steps:
        steps.append(
            {
                "index": len(steps),
                "title": "Verify the fix",
                "body": result.verification_steps,
                "cta": "Rescan",
            }
        )

    return {
        "scan_id": scan.id,
        "score": scan.score,
        "grade": scan.grade,
        "open_count": len(open_vulns),
        "priority_vulnerability_id": priority.id,
        "priority_title": priority.title,
        "priority_severity": priority.severity,
        "plain_intro": result.summary,
        "steps": steps,
        "source": result.source,
        "fallback_notice": result.fallback_notice if result.source == "fallback" else None,
    }


def _steps_from_remediation(remediation: str, priority: Vulnerability) -> list[dict]:
    lines = [ln.strip(" -") for ln in (remediation or "").splitlines() if ln.strip()]
    numbered = []
    for line in lines:
        cleaned = re.sub(r"^\d+[\).:-]\s*", "", line).strip()
        if cleaned:
            numbered.append(cleaned)
    if not numbered:
        numbered = [
            f"Read why this matters: {priority.description}",
            f"Apply the recommended fix: {priority.recommendation}",
            "Mark the related alert as Fixing while you deploy the change.",
        ]
    steps = []
    for idx, body in enumerate(numbered[:5]):
        steps.append(
            {
                "index": idx,
                "title": f"Step {idx + 1}",
                "body": body,
                "cta": "Open finding" if idx == 0 else None,
            }
        )
    return steps
