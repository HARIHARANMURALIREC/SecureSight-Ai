from fastapi import APIRouter

from app.api.deps import CurrentUser, DbDep
from app.schemas.misc import DashboardOut
from app.services.dashboard_service import dashboard_payload

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("", response_model=DashboardOut)
def dashboard(db: DbDep, user: CurrentUser):
    return dashboard_payload(db, user)
