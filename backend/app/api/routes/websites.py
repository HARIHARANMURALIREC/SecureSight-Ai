from fastapi import APIRouter, BackgroundTasks, Request

from app.api.deps import CurrentUser, DbDep
from app.core.config import get_settings
from app.core.exceptions import AppError
from app.core.rate_limit import scan_limiter
from app.models import Scan
from app.schemas.misc import SubdomainDiscoveryOut, SubdomainScanRequest, ThirdPartyRiskOut
from app.schemas.scan import ComparisonOut, ScanOut
from app.schemas.website import (
    BulkImportOut,
    WebsiteCreate,
    WebsiteOut,
    WebsiteUpdate,
)
from app.scanners.ct_subdomains import discover_subdomains
from app.scanners.ssrf import validate_scan_target
from app.services.scan_service import create_scan_record, run_scan_job, serialize_scan
from app.services.bulk_import_service import import_websites, parse_csv_bytes, parse_json_payload
from app.services.third_party_service import latest_third_party_risk
from app.services.website_service import (
    create_website,
    delete_website,
    get_owned_website,
    list_websites,
    serialize_website,
    update_website,
)

router = APIRouter(prefix="/api/websites", tags=["websites"])


@router.get("", response_model=list[WebsiteOut])
def list_all(db: DbDep, user: CurrentUser):
    return [serialize_website(db, w) for w in list_websites(db, user)]


@router.post("/bulk-import", response_model=BulkImportOut)
async def bulk_import(request: Request, db: DbDep, user: CurrentUser):
    """Import CSV or JSON URLs; each website is committed independently."""
    content_type = (request.headers.get("content-type") or "").lower()
    if content_type.startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file")
        if upload is None or not hasattr(upload, "read"):
            raise AppError("Choose a .csv file to import.", code="missing_file")
        filename = str(getattr(upload, "filename", "") or "").lower()
        if not filename.endswith(".csv"):
            raise AppError("Only .csv files are supported.", code="invalid_file_type")
        content = await upload.read(get_settings().max_bulk_import_bytes + 1)
        if len(content) > get_settings().max_bulk_import_bytes:
            raise AppError(
                "The CSV file is too large. Maximum size is 5 MB.",
                code="file_too_large",
                details={"max_bytes": get_settings().max_bulk_import_bytes},
            )
        rows = parse_csv_bytes(content)
    elif content_type.startswith("application/json"):
        try:
            payload = await request.json()
        except ValueError as exc:
            raise AppError("Invalid JSON import.", code="invalid_import") from exc
        rows = parse_json_payload(payload)
    else:
        raise AppError("Send a CSV file or a JSON array of URLs.", code="unsupported_import")

    return import_websites(db, user, rows)


@router.post("", response_model=WebsiteOut, status_code=201)
def create(payload: WebsiteCreate, background: BackgroundTasks, db: DbDep, user: CurrentUser):
    website = create_website(
        db,
        user,
        payload.name,
        payload.url,
        payload.monitoring_enabled,
        payload.monitoring_interval,
        payload.notify_on_critical,
    )
    scan_limiter.check(f"scan:{user.id}")
    scan = create_scan_record(db, user, website.url, "manual", website)
    background.add_task(run_scan_job, scan.id)
    return serialize_website(db, website)


@router.get("/{website_id}/third-party-risk", response_model=ThirdPartyRiskOut)
def third_party_risk(website_id: str, db: DbDep, user: CurrentUser):
    website = get_owned_website(db, user, website_id)
    return latest_third_party_risk(db, website)


@router.get("/{website_id}", response_model=WebsiteOut)
def get_one(website_id: str, db: DbDep, user: CurrentUser):
    return serialize_website(db, get_owned_website(db, user, website_id))


@router.patch("/{website_id}", response_model=WebsiteOut)
def patch(website_id: str, payload: WebsiteUpdate, db: DbDep, user: CurrentUser):
    website = get_owned_website(db, user, website_id)
    update_website(db, website, **payload.model_dump(exclude_unset=True))
    return serialize_website(db, website)


@router.delete("/{website_id}", status_code=204)
def remove(website_id: str, db: DbDep, user: CurrentUser):
    delete_website(db, get_owned_website(db, user, website_id))
    return None


@router.post("/{website_id}/scan", response_model=ScanOut, status_code=202)
def scan_now(website_id: str, background: BackgroundTasks, db: DbDep, user: CurrentUser):
    scan_limiter.check(f"scan:{user.id}")
    website = get_owned_website(db, user, website_id)
    scan = create_scan_record(db, user, website.url, "manual", website)
    background.add_task(run_scan_job, scan.id)
    return serialize_scan(scan, include_vulns=True)


@router.post("/{website_id}/rescan", response_model=ScanOut, status_code=202)
def rescan(website_id: str, background: BackgroundTasks, db: DbDep, user: CurrentUser):
    scan_limiter.check(f"scan:{user.id}")
    website = get_owned_website(db, user, website_id)
    scan = create_scan_record(db, user, website.url, "rescan", website)
    background.add_task(run_scan_job, scan.id)
    return serialize_scan(scan, include_vulns=True)


@router.post("/{website_id}/monitoring/start", response_model=WebsiteOut)
def start_monitoring(website_id: str, db: DbDep, user: CurrentUser):
    website = get_owned_website(db, user, website_id)
    update_website(db, website, monitoring_enabled=True)
    return serialize_website(db, website)


@router.post("/{website_id}/monitoring/pause", response_model=WebsiteOut)
def pause_monitoring(website_id: str, db: DbDep, user: CurrentUser):
    website = get_owned_website(db, user, website_id)
    update_website(db, website, monitoring_enabled=False)
    return serialize_website(db, website)


@router.get("/{website_id}/scans", response_model=list[ScanOut])
def history(website_id: str, db: DbDep, user: CurrentUser):
    website = get_owned_website(db, user, website_id)
    scans = db.query(Scan).filter(Scan.website_id == website.id).order_by(Scan.started_at.desc()).all()
    return [serialize_scan(s) for s in scans]


@router.get("/{website_id}/comparisons", response_model=list[ComparisonOut])
def comparisons(website_id: str, db: DbDep, user: CurrentUser):
    from app.models import ScanComparison

    website = get_owned_website(db, user, website_id)
    rows = (
        db.query(ScanComparison)
        .filter(ScanComparison.website_id == website.id)
        .order_by(ScanComparison.created_at.desc())
        .limit(20)
        .all()
    )
    out = []
    for row in rows:
        prev = db.query(Scan).filter(Scan.id == row.previous_scan_id).first()
        curr = db.query(Scan).filter(Scan.id == row.current_scan_id).first()
        item = ComparisonOut.model_validate(row)
        item.previous_score = prev.score if prev else None
        item.current_score = curr.score if curr else None
        out.append(item)
    return out


@router.get("/{website_id}/subdomains", response_model=SubdomainDiscoveryOut)
def list_subdomains(website_id: str, db: DbDep, user: CurrentUser):
    website = get_owned_website(db, user, website_id)
    rows = discover_subdomains(website.domain)
    return {
        "domain": website.domain,
        "count": len(rows),
        "subdomains": rows,
    }


@router.post("/{website_id}/subdomains/scan", response_model=list[ScanOut], status_code=202)
def scan_subdomains(
    website_id: str,
    payload: SubdomainScanRequest,
    background: BackgroundTasks,
    db: DbDep,
    user: CurrentUser,
):
    website = get_owned_website(db, user, website_id)
    apex = website.domain.lower().strip(".")
    hostnames = []
    for raw in payload.hostnames[:10]:
        host = (raw or "").strip().lower().lstrip("*.")
        if not host:
            continue
        if host != apex and not host.endswith("." + apex):
            raise AppError("Hostname must belong to this website's domain.", code="invalid_url", status_code=400)
        hostnames.append(host)
    if not hostnames:
        raise AppError("Select at least one hostname to scan.", code="invalid_url", status_code=400)

    scans = []
    for host in hostnames:
        target = validate_scan_target(f"https://{host}/")
        scan_limiter.check(f"scan:{user.id}")
        scan = create_scan_record(db, user, target, "subdomain", website=None)
        background.add_task(run_scan_job, scan.id)
        scans.append(serialize_scan(scan, include_vulns=True))
    return scans
