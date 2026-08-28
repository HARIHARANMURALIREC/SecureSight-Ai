from fastapi import APIRouter, BackgroundTasks

from app.api.deps import CurrentUser, DbDep
from app.core.rate_limit import scan_limiter
from app.models import AiAnalysis
from app.schemas.scan import QuickScanRequest, ScanOut, VulnerabilityOut
from app.services.scan_service import (
    create_scan_record,
    get_owned_scan,
    run_scan_job,
    serialize_scan,
    serialize_vulnerability,
)

router = APIRouter(prefix="/api/scans", tags=["scans"])


@router.get("", response_model=list[ScanOut])
def list_scans(db: DbDep, user: CurrentUser, limit: int = 12):
    from app.models import Scan

    rows = (
        db.query(Scan)
        .filter(Scan.user_id == user.id)
        .order_by(Scan.started_at.desc())
        .limit(min(max(limit, 1), 50))
        .all()
    )
    return [serialize_scan(s) for s in rows]


@router.post("/quick", response_model=ScanOut, status_code=202)
def quick_scan(payload: QuickScanRequest, background: BackgroundTasks, db: DbDep, user: CurrentUser) -> dict:
    scan_limiter.check(f"scan:{user.id}")
    scan = create_scan_record(db, user, payload.url, "quick")
    background.add_task(run_scan_job, scan.id)
    return serialize_scan(scan, include_vulns=True)


@router.get("/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: str, db: DbDep, user: CurrentUser) -> dict:
    scan = get_owned_scan(db, user, scan_id)
    return serialize_scan(scan, include_vulns=True)


@router.get("/{scan_id}/vulnerabilities", response_model=list[VulnerabilityOut])
def scan_vulnerabilities(scan_id: str, db: DbDep, user: CurrentUser):
    scan = get_owned_scan(db, user, scan_id)
    latest = {}
    rows = db.query(AiAnalysis).filter(AiAnalysis.scan_id == scan.id).order_by(AiAnalysis.generated_at.desc()).all()
    for row in rows:
        if row.vulnerability_id and row.vulnerability_id not in latest:
            latest[row.vulnerability_id] = row
    return [serialize_vulnerability(v, latest.get(v.id)) for v in scan.vulnerabilities]
