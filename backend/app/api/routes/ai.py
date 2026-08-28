import json

from fastapi import APIRouter

from app.ai.groq_client import analyze_finding, copilot_answer, explain_finding_simply, explain_third_party_risk
from app.api.deps import CurrentUser, DbDep
from app.core.exceptions import ForbiddenError, NotFoundError

from app.models import AiAnalysis, Scan, ScanThirdPartyDomain, ThirdPartyScan, Vulnerability
from app.schemas.misc import (
    CoachSessionOut,
    CopilotRequest,
    CopilotResponse,
    ExplainSimpleRequest,
    ExplainSimpleResponse,
    ThirdPartyExplainRequest,
)
from app.schemas.scan import AiAnalysisOut
from app.services.coach_service import build_coach_session

router = APIRouter(prefix="/api/ai", tags=["ai"])


@router.post("/copilot", response_model=CopilotResponse)
def copilot(payload: CopilotRequest, db: DbDep, user: CurrentUser):
    query = db.query(Scan).filter(Scan.user_id == user.id, Scan.status != "running")
    if payload.scan_id:
        query = query.filter(Scan.id == payload.scan_id)
    scans = query.order_by(Scan.started_at.desc()).limit(3).all()
    if payload.scan_id and scans and scans[0].user_id != user.id:
        raise ForbiddenError()
    lines = []
    for scan in scans:
        lines.append(f"Scan {scan.id} url={scan.url} score={scan.score} grade={scan.grade}")
        for vuln in scan.vulnerabilities[:12]:
            lines.append(f"- {vuln.severity} {vuln.title} [{vuln.fingerprint}] status={vuln.status}")
    context = "\n".join(lines) or "No scans yet for this account."
    result = copilot_answer(payload.message, context)
    return CopilotResponse(reply=result.summary, source=result.source, fallback_notice=result.fallback_notice)


@router.get("/coach/{scan_id}", response_model=CoachSessionOut)
def coach(scan_id: str, db: DbDep, user: CurrentUser):
    return build_coach_session(db, user, scan_id)


@router.post("/explain-simple", response_model=ExplainSimpleResponse)
def explain_simple(payload: ExplainSimpleRequest, db: DbDep, user: CurrentUser):
    vuln = db.query(Vulnerability).filter(Vulnerability.id == payload.vulnerability_id).first()
    if not vuln:
        raise NotFoundError("Finding not found.")
    scan = db.query(Scan).filter(Scan.id == vuln.scan_id).first()
    if not scan or scan.user_id != user.id:
        raise ForbiddenError()
    result = explain_finding_simply(
        {
            "title": vuln.title,
            "severity": vuln.severity,
            "category": vuln.category,
            "description": vuln.description,
            "evidence": vuln.evidence,
            "impact": vuln.impact,
            "recommendation": vuln.recommendation,
            "affected_component": vuln.affected_component,
            "fingerprint": vuln.fingerprint,
        }
    )
    return ExplainSimpleResponse(
        plain_summary=result.summary,
        why_it_matters=result.impact or result.severity_explanation,
        what_to_do=result.remediation,
        source=result.source,
        fallback_notice=result.fallback_notice if result.source == "fallback" else None,
    )


@router.post("/explain-third-party", response_model=ExplainSimpleResponse)
def explain_third_party(payload: ThirdPartyExplainRequest, db: DbDep, user: CurrentUser):
    scan = db.query(Scan).filter(Scan.id == payload.scan_id).first()
    if not scan:
        raise NotFoundError("Scan not found.")
    if scan.user_id != user.id:
        raise ForbiddenError()
    if not scan.website_id:
        raise NotFoundError("This scan is not linked to a monitored website.")
    summary = db.query(ThirdPartyScan).filter(ThirdPartyScan.scan_id == scan.id).first()
    if not summary:
        raise NotFoundError("Third-party risk is not available for this scan.")
    snapshots = db.query(ScanThirdPartyDomain).filter(ScanThirdPartyDomain.third_party_scan_id == summary.id).all()
    domains = []
    for row in snapshots:
        try:
            issues = json.loads(row.issues_json or "[]")
        except (TypeError, ValueError):
            issues = []
        domains.append({"domain": row.domain, "issues": issues})
    result = explain_third_party_risk(
        {
            "primary_score": scan.score,
            "vendor_risk_score": summary.vendor_risk_score,
            "risk_level": summary.risk_level,
            "detected_count": summary.detected_count,
            "assessed_count": summary.assessed_count,
            "domains": domains,
        }
    )
    return ExplainSimpleResponse(
        plain_summary=result.summary,
        why_it_matters=result.impact or result.severity_explanation,
        what_to_do=result.remediation,
        source=result.source,
        fallback_notice=result.fallback_notice if result.source == "fallback" else None,
    )


@router.post("/remediation", response_model=AiAnalysisOut)
def remediation(payload: dict, db: DbDep, user: CurrentUser):
    vuln_id = payload.get("vulnerability_id")
    stack_hint = payload.get("stack_hint")
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise NotFoundError("Finding not found.")
    scan = db.query(Scan).filter(Scan.id == vuln.scan_id).first()
    if not scan or scan.user_id != user.id:
        raise ForbiddenError()
    result = analyze_finding(
        {
            "title": vuln.title,
            "severity": vuln.severity,
            "category": vuln.category,
            "description": vuln.description,
            "evidence": vuln.evidence,
            "impact": vuln.impact,
            "recommendation": vuln.recommendation,
            "affected_component": vuln.affected_component,
            "fingerprint": vuln.fingerprint,
        },
        stack_hint=stack_hint,
    )
    row = AiAnalysis(
        vulnerability_id=vuln.id,
        scan_id=vuln.scan_id,
        explanation=result.summary,
        impact=result.impact,
        remediation=result.remediation,
        code_example=result.code_example,
        summary=result.summary,
        root_cause=result.root_cause,
        verification_steps=result.verification_steps,
        source=result.source,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    notice = result.fallback_notice if result.source == "fallback" else None
    return AiAnalysisOut.model_validate(row).model_copy(update={"fallback_notice": notice})
