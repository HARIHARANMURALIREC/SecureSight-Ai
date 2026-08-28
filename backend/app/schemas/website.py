from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, HttpUrl

from app.schemas.auth import ORMModel


class WebsiteCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    url: str = Field(min_length=3, max_length=2048)
    monitoring_enabled: bool = False
    monitoring_interval: int = Field(default=60, description="Minutes: 5, 15, 60, 360, 1440")
    notify_on_critical: bool = True


class WebsiteUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    monitoring_enabled: Optional[bool] = None
    monitoring_interval: Optional[int] = None


class WebsiteOut(ORMModel):
    id: str
    user_id: str
    url: str
    domain: str
    name: str
    monitoring_enabled: bool
    monitoring_interval: int
    notify_on_critical: bool = True
    last_scan_at: Optional[datetime] = None
    next_scan_at: Optional[datetime] = None
    current_score: Optional[float] = None
    status: str
    demo_key: Optional[str] = None
    tls_expires_at: Optional[datetime] = None
    tls_days_remaining: Optional[int] = None
    last_uptime_ok: Optional[bool] = None
    stack_hints: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    open_issues: int = 0
    resolved_issues: int = 0


class BulkImportAdded(BaseModel):
    row: int
    website_id: str
    url: str
    name: str
    monitoring_interval: int
    notify_on_critical: bool
    scan_queued: bool = True


class BulkImportSkipped(BaseModel):
    row: int
    url: str
    reason: str


class BulkImportFailed(BaseModel):
    row: int
    url: str
    reason: str


class BulkImportOut(BaseModel):
    added: list[BulkImportAdded]
    skipped: list[BulkImportSkipped]
    failed: list[BulkImportFailed]
    total_rows: int
    limit: int
    current_count: int
