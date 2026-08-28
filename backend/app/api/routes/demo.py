from fastapi import APIRouter

from app.api.deps import CurrentUser, DbDep
from app.core.config import get_settings
from app.core.exceptions import AppError
from app.schemas.misc import DemoSimulateRequest
from app.services.demo_service import simulate_security_change

router = APIRouter(prefix="/api/demo", tags=["demo"])


@router.post("/simulate-change")
def simulate(payload: DemoSimulateRequest, db: DbDep, user: CurrentUser):
    settings = get_settings()
    if not settings.is_demo_enabled:
        raise AppError("Not found.", status_code=404, code="not_found")
    return simulate_security_change(db, user, payload.website_id, payload.state)
