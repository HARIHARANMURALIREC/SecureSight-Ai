from fastapi import APIRouter

from app.core.config import get_settings
from app.workers.heartbeat import worker_is_alive

router = APIRouter(prefix="/api/health", tags=["health"])


@router.get("")
def health():
    return {"status": "ok", "service": "securesight-ai"}


@router.get("/worker")
def worker():
    alive = worker_is_alive()
    return {
        "worker_available": alive,
        "message": None if alive else "Monitoring worker unavailable",
        "demo_mode": get_settings().is_demo_enabled,
    }
