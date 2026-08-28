from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


def _normalize_email(value: str) -> str:
    email = (value or "").strip().lower()
    if "@" not in email or email.startswith("@") or email.endswith("@"):
        raise ValueError("Enter a valid email address.")
    local, _, domain = email.partition("@")
    if not local or not domain or " " in email:
        raise ValueError("Enter a valid email address.")
    return email


class RegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: str
    password: str = Field(min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def email_ok(cls, value: str) -> str:
        return _normalize_email(value)


class LoginRequest(BaseModel):
    email: str
    password: str

    @field_validator("email")
    @classmethod
    def email_ok(cls, value: str) -> str:
        return _normalize_email(value)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserSettingsUpdate(BaseModel):
    email_notifications: Optional[bool] = None
    high_severity_alerts: Optional[bool] = None
    medium_severity_alerts: Optional[bool] = None
    certificate_alerts: Optional[bool] = None
    in_app_notifications: Optional[bool] = None
    scan_complete_emails: Optional[bool] = None
    digest_emails: Optional[bool] = None
    digest_frequency: Optional[str] = Field(default=None, pattern="^(daily|weekly|off)$")
    nudge_emails: Optional[bool] = None


class UserOut(ORMModel):
    id: str
    name: str
    email: str
    email_notifications: bool
    high_severity_alerts: bool
    medium_severity_alerts: bool
    certificate_alerts: bool
    in_app_notifications: bool
    scan_complete_emails: bool = True
    digest_emails: bool = True
    digest_frequency: str = "weekly"
    nudge_emails: bool = True
    created_at: datetime
