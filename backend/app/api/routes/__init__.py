from fastapi import APIRouter

from app.api.routes import ai, auth, dashboard, demo, health, notifications, reports, scans, websites
from app.api.routes import vulnerabilities

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(scans.router)
api_router.include_router(websites.router)
api_router.include_router(vulnerabilities.router)
api_router.include_router(notifications.router)
api_router.include_router(ai.router)
api_router.include_router(reports.router)
api_router.include_router(dashboard.router)
api_router.include_router(demo.router)
