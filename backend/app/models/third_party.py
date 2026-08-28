from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models.user import new_id, utcnow


class ThirdPartyDomain(Base):
    """Shared cache entry; it is intentionally independent of any user or scan."""

    __tablename__ = "third_party_domains"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    domain: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    category: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    last_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    https_enforced: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    tls_valid: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    hsts_present: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    risk_level: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)
    breach_flag: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)

    snapshots = relationship("ScanThirdPartyDomain", back_populates="domain_ref")


class ThirdPartyScan(Base):
    """One scan-level summary, including empty and unavailable states."""

    __tablename__ = "third_party_scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), unique=True, index=True, nullable=False)
    website_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("websites.id"), index=True, nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="unavailable", nullable=False)
    detected_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    assessed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    vendor_risk_score: Mapped[Optional[float]] = mapped_column(nullable=True)
    risk_level: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)
    combined_exposure: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)
    breakdown_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    ai_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan = relationship("Scan")
    website = relationship("Website")
    domains = relationship("ScanThirdPartyDomain", back_populates="scan", cascade="all, delete-orphan")


class ScanThirdPartyDomain(Base):
    """Immutable-ish scan snapshot of a shared domain assessment."""

    __tablename__ = "scan_third_party_domains"
    __table_args__ = (UniqueConstraint("third_party_scan_id", "third_party_domain_id", name="uq_scan_third_party_domain"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    third_party_scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("third_party_scans.id"), index=True, nullable=False)
    third_party_domain_id: Mapped[str] = mapped_column(String(36), ForeignKey("third_party_domains.id"), index=True, nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    observed_host: Mapped[str] = mapped_column(String(255), nullable=False)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)
    https_enforced: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    tls_valid: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    hsts_present: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    breach_flag: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    last_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    issues_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)

    scan = relationship("ThirdPartyScan", back_populates="domains")
    domain_ref = relationship("ThirdPartyDomain", back_populates="snapshots")
