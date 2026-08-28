from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field

from app.schemas.auth import ORMModel


class QuickScanRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)


class AiAnalysisOut(ORMModel):
    id: str
    vulnerability_id: Optional[str] = None
    scan_id: Optional[str] = None
    explanation: str
    impact: str
    remediation: str
    code_example: str
    summary: str
    root_cause: str
    verification_steps: str
    source: str
    generated_at: datetime
    fallback_notice: Optional[str] = None


class VulnerabilityOut(ORMModel):
    id: str
    scan_id: str
    title: str
    category: str
    severity: str
    description: str
    evidence: str
    recommendation: str
    impact: str
    affected_component: str
    fingerprint: str
    status: str
    created_at: datetime
    ai_analysis: Optional[AiAnalysisOut] = None


class ScanOut(ORMModel):
    id: str
    website_id: Optional[str] = None
    user_id: Optional[str] = None
    url: str
    score: Optional[float] = None
    grade: Optional[str] = None
    scan_type: str
    started_at: datetime
    completed_at: Optional[datetime] = None
    status: str
    scanner_version: str
    progress_step: int
    progress_message: str
    error_message: Optional[str] = None
    vulnerability_count: int = 0
    severity_counts: dict[str, int] = {}
    vulnerabilities: list[VulnerabilityOut] = []


class VulnerabilityStatusUpdate(BaseModel):
    status: str = Field(pattern="^(open|resolved|accepted)$")


class ComparisonOut(ORMModel):
    id: str
    website_id: str
    previous_scan_id: str
    current_scan_id: str
    new_findings: list
    resolved_findings: list
    changed_findings: list
    score_change: float
    created_at: datetime
    previous_score: Optional[float] = None
    current_score: Optional[float] = None
