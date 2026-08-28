from datetime import datetime, timezone
from typing import Optional
from uuid import uuid4

from sqlalchemy import Boolean, DateTime, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid4())


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    email_notifications: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    high_severity_alerts: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    medium_severity_alerts: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    certificate_alerts: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    in_app_notifications: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    scan_complete_emails: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    digest_emails: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    digest_frequency: Mapped[str] = mapped_column(String(16), default="weekly", nullable=False)
    nudge_emails: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_digest_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    websites = relationship("Website", back_populates="user", cascade="all, delete-orphan")
    scans = relationship("Scan", back_populates="user")
    alerts = relationship("Alert", back_populates="user", cascade="all, delete-orphan")
