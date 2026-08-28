from __future__ import annotations

import time
from pathlib import Path

from app.core.config import get_settings


def heartbeat_path() -> Path:
    return Path(get_settings().worker_heartbeat_path)


def write_heartbeat() -> None:
    path = heartbeat_path()
    path.write_text(str(time.time()), encoding="utf-8")


def worker_is_alive() -> bool:
    settings = get_settings()
    path = heartbeat_path()
    if not path.exists():
        return False
    try:
        stamp = float(path.read_text(encoding="utf-8").strip())
    except ValueError:
        return False
    return (time.time() - stamp) < settings.worker_heartbeat_stale_seconds
