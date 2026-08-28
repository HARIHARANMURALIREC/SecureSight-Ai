import logging

from fastapi import APIRouter
from fastapi.responses import Response

from app.api.deps import CurrentUser, DbDep
from app.core.exceptions import ForbiddenError, NotFoundError
from app.models import Scan
from app.services.report_service import build_report_html, build_report_pdf

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.post("/{scan_id}")
def generate_report(scan_id: str, db: DbDep, user: CurrentUser):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise NotFoundError("Scan not found.")
    if scan.user_id != user.id:
        raise ForbiddenError()
    try:
        pdf = build_report_pdf(db, scan)
        return Response(
            content=pdf,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="securesight-{scan.id[:8]}.pdf"'},
        )
    except Exception:
        logger.exception("pdf report failed for scan %s; falling back to html", scan.id)
        html = build_report_html(db, scan)
        return Response(
            content=html.encode("utf-8"),
            media_type="text/html",
            headers={"Content-Disposition": f'attachment; filename="securesight-{scan.id[:8]}.html"'},
        )
