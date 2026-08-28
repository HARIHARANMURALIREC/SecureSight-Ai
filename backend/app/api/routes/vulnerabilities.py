from fastapi import APIRouter, BackgroundTasks

from app.ai.groq_client import analyze_finding
from app.api.deps import CurrentUser, DbDep
from app.core.exceptions import ForbiddenError, NotFoundError
from app.core.rate_limit import scan_limiter
from app.models import AiAnalysis, Scan, Vulnerability
from app.schemas.scan import AiAnalysisOut, VulnerabilityOut, VulnerabilityStatusUpdate
from app.services.scan_service import (
    create_scan_record,
    run_scan_job,
    serialize_scan,
    serialize_vulnerability,
)

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])


def _owned_vuln(db, user, vuln_id: str) -> Vulnerability:
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise NotFoundError("Finding not found.")
    scan = db.query(Scan).filter(Scan.id == vuln.scan_id).first()
    if not scan or scan.user_id != user.id:
        raise ForbiddenError()
    return vuln


@router.get("/{vuln_id}", response_model=VulnerabilityOut)
def get_vuln(vuln_id: str, db: DbDep, user: CurrentUser):
    vuln = _owned_vuln(db, user, vuln_id)
    analysis = (
        db.query(AiAnalysis)
        .filter(AiAnalysis.vulnerability_id == vuln.id)
        .order_by(AiAnalysis.generated_at.desc())
        .first()
    )
    return serialize_vulnerability(vuln, analysis)


@router.patch("/{vuln_id}/status", response_model=VulnerabilityOut)
def update_status(vuln_id: str, payload: VulnerabilityStatusUpdate, db: DbDep, user: CurrentUser):
    vuln = _owned_vuln(db, user, vuln_id)
    vuln.status = payload.status
    db.add(vuln)
    db.commit()
    db.refresh(vuln)
    analysis = (
        db.query(AiAnalysis)
        .filter(AiAnalysis.vulnerability_id == vuln.id)
        .order_by(AiAnalysis.generated_at.desc())
        .first()
    )
    return serialize_vulnerability(vuln, analysis)


@router.post("/{vuln_id}/ai-analysis", response_model=AiAnalysisOut)
def generate_ai(vuln_id: str, db: DbDep, user: CurrentUser):
    vuln = _owned_vuln(db, user, vuln_id)
    existing = (
        db.query(AiAnalysis)
        .filter(AiAnalysis.vulnerability_id == vuln.id)
        .order_by(AiAnalysis.generated_at.desc())
        .first()
    )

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
        }
    )
    row = existing or AiAnalysis(vulnerability_id=vuln.id, scan_id=vuln.scan_id)
    row.explanation = result.summary
    row.impact = result.impact
    row.remediation = result.remediation
    row.code_example = result.code_example
    row.summary = result.summary
    row.root_cause = result.root_cause
    row.verification_steps = result.verification_steps
    row.source = result.source
    db.add(row)
    db.commit()
    db.refresh(row)
    notice = result.fallback_notice if result.source == "fallback" else None
    return AiAnalysisOut.model_validate(row).model_copy(update={"fallback_notice": notice})


@router.post("/{vuln_id}/rescan")
def rescan_from_finding(vuln_id: str, background: BackgroundTasks, db: DbDep, user: CurrentUser):
    vuln = _owned_vuln(db, user, vuln_id)
    scan = db.query(Scan).filter(Scan.id == vuln.scan_id).first()
    scan_limiter.check(f"scan:{user.id}")
    website = None
    if scan and scan.website_id:
        from app.models import Website

        website = db.query(Website).filter(Website.id == scan.website_id).first()
    url = scan.url if scan else None
    if not url:
        raise NotFoundError("Original scan URL is unavailable.")
    new_scan = create_scan_record(db, user, url, "rescan", website)
    background.add_task(run_scan_job, new_scan.id)
    return serialize_scan(new_scan, include_vulns=True)
