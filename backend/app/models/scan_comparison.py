from datetime import datetime

from sqlalchemy import DateTime, Float, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import JSON

from app.db.session import Base
from app.models.user import new_id, utcnow


class ScanComparison(Base):
    __tablename__ = "scan_comparisons"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    website_id: Mapped[str] = mapped_column(String(36), ForeignKey("websites.id"), index=True, nullable=False)
    previous_scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False)
    current_scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), nullable=False)
    new_findings: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    resolved_findings: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    changed_findings: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    score_change: Mapped[float] = mapped_column(Float, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    website = relationship("Website", back_populates="comparisons")
    previous_scan = relationship("Scan", foreign_keys=[previous_scan_id])
    current_scan = relationship("Scan", foreign_keys=[current_scan_id])
