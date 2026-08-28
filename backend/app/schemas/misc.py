from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field

from app.schemas.auth import ORMModel


class AlertOut(ORMModel):
    id: str
    user_id: str
    website_id: Optional[str] = None
    vulnerability_id: Optional[str] = None
    title: str
    message: str
    severity: str
    alert_type: str
    is_read: bool
    email_sent: bool
    action_status: str = "open"
    snoozed_until: Optional[datetime] = None
    actioned_at: Optional[datetime] = None
    created_at: datetime
    website_name: Optional[str] = None


class AlertActionRequest(BaseModel):
    action: str = Field(pattern="^(acknowledge|snooze|fixing|reopen)$")
    snooze_hours: int = Field(default=24, ge=1, le=168)


class CopilotRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    scan_id: Optional[str] = None


class CopilotResponse(BaseModel):
    reply: str
    source: str
    fallback_notice: Optional[str] = None


class RemediationRequest(BaseModel):
    vulnerability_id: str
    stack_hint: Optional[str] = None


class ExplainSimpleRequest(BaseModel):
    vulnerability_id: str


class ExplainSimpleResponse(BaseModel):
    plain_summary: str
    why_it_matters: str
    what_to_do: str
    source: str
    fallback_notice: Optional[str] = None


class CoachStep(BaseModel):
    index: int
    title: str
    body: str
    cta: Optional[str] = None


class CoachSessionOut(BaseModel):
    scan_id: str
    score: Optional[float] = None
    grade: Optional[str] = None
    open_count: int
    priority_vulnerability_id: Optional[str] = None
    priority_title: Optional[str] = None
    priority_severity: Optional[str] = None
    plain_intro: str
    steps: list[CoachStep]
    source: str
    fallback_notice: Optional[str] = None


class DashboardOut(BaseModel):
    websites: int
    active_monitoring: int
    open_vulnerabilities: int
    unread_alerts: int
    average_score: Optional[float] = None
    severity_counts: dict[str, int]
    recent_scans: list
    recent_vulnerabilities: list
    recent_alerts: list
    monitored_websites: list
    score_history: list
    worker_available: bool
    tls_expiry: list = []
    uptime: list = []


class SubdomainOut(BaseModel):
    hostname: str
    scannable: bool
    block_reason: Optional[str] = None


class SubdomainDiscoveryOut(BaseModel):
    domain: str
    count: int
    subdomains: list[SubdomainOut]


class SubdomainScanRequest(BaseModel):
    hostnames: list[str] = Field(default_factory=list, max_length=10)


class ThirdPartyIssueOut(BaseModel):
    title: str
    severity: str
    description: str
    evidence: str
    impact: str
    recommendation: str


class ThirdPartyDomainOut(BaseModel):
    domain: str
    category: str
    observed_host: str
    occurrence_count: int
    risk_level: str
    https_enforced: Optional[bool] = None
    tls_valid: Optional[bool] = None
    hsts_present: Optional[bool] = None
    breach_flag: Optional[bool] = None
    last_checked_at: Optional[datetime] = None
    issues: list[ThirdPartyIssueOut] = []


class ThirdPartyRiskOut(BaseModel):
    website_id: str
    scan_id: Optional[str] = None
    primary_score: Optional[float] = None
    status: str
    detected_count: int
    assessed_count: int
    vendor_risk_score: Optional[float] = None
    risk_level: str
    combined_exposure: str
    breakdown: dict = {}
    ai_summary: Optional[str] = None
    domains: list[ThirdPartyDomainOut] = []


class ThirdPartyExplainRequest(BaseModel):
    scan_id: str


class DemoSimulateRequest(BaseModel):
    website_id: Optional[str] = None
    state: Optional[str] = None
