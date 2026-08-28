from dataclasses import dataclass, field
from typing import Any, Optional


SEVERITIES = ("critical", "high", "medium", "low", "informational")
CATEGORIES = (
    "ssl_tls",
    "headers",
    "cookies",
    "redirects",
    "information_disclosure",
    "availability",
    "url",
    "dns_email",
    "mixed_content",
    "tech_stack",
    "cors",
)


@dataclass
class Finding:
    title: str
    category: str
    severity: str
    description: str
    evidence: str
    recommendation: str
    impact: str
    fingerprint: str
    affected_component: str = ""


@dataclass
class CookieMeta:
    name: str
    secure: bool
    httponly: bool
    samesite: Optional[str]


@dataclass
class TlsInfo:
    enabled: bool = False
    valid: bool = False
    expired: bool = False
    expires_soon: bool = False
    days_until_expiry: Optional[int] = None
    not_after: Optional[str] = None
    issuer: str = ""
    subject: str = ""
    hostname_match: bool = False
    tls_version: str = ""
    error: Optional[str] = None


@dataclass
class FetchResult:
    requested_url: str
    final_url: str
    scheme: str
    host: str
    status_code: Optional[int] = None
    elapsed_ms: Optional[int] = None
    content_type: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[CookieMeta] = field(default_factory=list)
    redirect_chain: list[str] = field(default_factory=list)
    body_snippet: str = ""
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    tls: Optional[TlsInfo] = None
    server: str = ""
    powered_by: str = ""


@dataclass
class ScanOutcome:
    findings: list[Finding]
    score: int
    grade: str
    fetch: Optional[FetchResult]
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    target_status: str = "completed"
    extras: dict[str, Any] = field(default_factory=dict)
