from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models.user import new_id, utcnow


class Website(Base):
    __tablename__ = "websites"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"), index=True, nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    monitoring_enabled: Mapped[bool] = mapped_column(default=False, nullable=False)
    monitoring_interval: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    notify_on_critical: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_scan_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    next_scan_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), index=True, nullable=True)
    current_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="attention", nullable=False)
    demo_key: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    tls_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    tls_days_remaining: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    last_uptime_ok: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    stack_hints: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    user = relationship("User", back_populates="websites")
    scans = relationship("Scan", back_populates="website")
    alerts = relationship("Alert", back_populates="website")
    comparisons = relationship("ScanComparison", back_populates="website", cascade="all, delete-orphan")
