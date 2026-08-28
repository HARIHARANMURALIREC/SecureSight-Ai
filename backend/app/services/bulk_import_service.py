"""Server-side parsing and import orchestration for website bulk imports."""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse, urlunparse

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AppError
from app.models import User, Website
from app.scanners.ssrf import validate_scan_target
from app.services.website_service import create_website

FREQUENCIES = {
    "5": 5,
    "5m": 5,
    "5min": 5,
    "15": 15,
    "15m": 15,
    "15min": 15,
    "60": 60,
    "60m": 60,
    "hourly": 60,
    "1h": 60,
    "360": 360,
    "6h": 360,
    "6 hours": 360,
    "1440": 1440,
    "daily": 1440,
    "24h": 1440,
}
TRUE_VALUES = {"1", "true", "yes", "y", "on"}
FALSE_VALUES = {"0", "false", "no", "n", "off"}


@dataclass
class ImportRow:
    row: int
    url: str
    name: str
    interval: int
    notify_on_critical: bool


def parse_csv_bytes(content: bytes) -> list[dict[str, Any]]:
    if not content or not content.strip():
        raise AppError("The CSV file is empty.", code="empty_import")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AppError("The CSV file must be UTF-8 encoded.", code="malformed_csv") from exc

    rows: list[dict[str, Any]] = []
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
        headers = [(header or "").strip().lower() for header in (reader.fieldnames or [])]
        if not reader.fieldnames:
            raise AppError("The CSV file has no header row.", code="malformed_csv")
        if "url" not in headers:
            raise AppError("CSV must include a url column.", code="missing_url_column")

        header_map = {header.strip().lower(): header for header in reader.fieldnames if header}
        for row_number, row in enumerate(reader, start=2):
            if None in row:
                raise AppError(f"CSV row {row_number} has too many columns.", code="malformed_csv")
            rows.append(
                {
                    "url": row.get(header_map["url"], ""),
                    "name": row.get(header_map.get("name", ""), ""),
                    "scan_frequency": row.get(header_map.get("scan_frequency", ""), ""),
                    "notify_on_critical": row.get(header_map.get("notify_on_critical", ""), ""),
                }
            )
    except csv.Error as exc:
        raise AppError("The CSV file is malformed.", code="malformed_csv") from exc
    if not rows:
        raise AppError("The CSV file has no website rows.", code="empty_import")
    return rows


def parse_json_payload(payload: Any) -> list[dict[str, Any]]:
    source = payload
    if isinstance(payload, dict):
        source = payload.get("urls", payload.get("websites"))
    if not isinstance(source, list):
        raise AppError("JSON import must be an array of URLs.", code="invalid_import")
    if not source:
        raise AppError("No URLs were provided.", code="empty_import")

    rows: list[dict[str, Any]] = []
    for item in source:
        if isinstance(item, str):
            rows.append({"url": item})
        elif isinstance(item, dict):
            rows.append(item)
        else:
            rows.append({"url": ""})
    return rows


def import_websites(
    db: Session,
    user: User,
    raw_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    settings = get_settings()
    if len(raw_rows) > settings.max_bulk_import_rows:
        raise AppError(
            f"Import contains {len(raw_rows)} rows. The maximum is {settings.max_bulk_import_rows}.",
            status_code=400,
            code="too_many_rows",
            details={"max_rows": settings.max_bulk_import_rows, "received": len(raw_rows)},
        )

    current_websites = db.query(Website).filter(Website.user_id == user.id).all()
    current_count = len(current_websites)
    existing_urls = {_canonical_url(website.url) for website in current_websites}
    seen_urls: set[str] = set()
    valid_rows: list[ImportRow] = []
    skipped: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []

    for row_number, raw in enumerate(raw_rows, start=1):
        raw_url = str(raw.get("url") or "").strip()
        if not raw_url:
            failed.append({"row": row_number, "url": "", "reason": "URL is empty."})
            continue

        try:
            normalized = _normalize_import_url(raw_url)
            interval = _parse_frequency(raw.get("scan_frequency"))
            notify = _parse_notify(raw.get("notify_on_critical"))
            # This is intentionally server-side and reuses the same SSRF validation
            # as the manual website creation flow.
            validate_scan_target(normalized)
        except AppError as exc:
            failed.append({"row": row_number, "url": raw_url, "reason": exc.message})
            continue

        canonical = _canonical_url(normalized)
        if canonical in existing_urls or canonical in seen_urls:
            skipped.append({"row": row_number, "url": normalized, "reason": "Duplicate website."})
            continue
        seen_urls.add(canonical)
        host = urlparse(normalized).hostname or normalized
        name = str(raw.get("name") or "").strip()[:160] or host
        valid_rows.append(
            ImportRow(
                row=row_number,
                url=normalized,
                name=name,
                interval=interval,
                notify_on_critical=notify,
            )
        )

    limit = settings.max_websites_per_user
    if current_count + len(valid_rows) > limit:
        available = max(0, limit - current_count)
        raise AppError(
            f"You can monitor up to {limit} sites. You currently monitor {current_count}, "
            f"and this import needs {len(valid_rows)} more. Trim the list to {available} or fewer.",
            status_code=400,
            code="plan_limit",
            details={
                "limit": limit,
                "current_count": current_count,
                "requested": len(valid_rows),
                "available": available,
            },
        )

    added: list[dict[str, Any]] = []
    for row in valid_rows:
        try:
            # create_website is the same service used by POST /api/websites.
            # Monitoring starts with next_scan_at=now, so the worker queues the
            # initial scan without blocking this request.
            website = create_website(
                db,
                user,
                row.name,
                row.url,
                monitoring_enabled=True,
                interval=row.interval,
                notify_on_critical=row.notify_on_critical,
            )
            added.append(
                {
                    "row": row.row,
                    "website_id": website.id,
                    "url": website.url,
                    "name": website.name,
                    "monitoring_interval": website.monitoring_interval,
                    "notify_on_critical": website.notify_on_critical,
                    "scan_queued": True,
                }
            )
        except AppError as exc:
            failed.append({"row": row.row, "url": row.url, "reason": exc.message})
        except SQLAlchemyError:
            db.rollback()
            failed.append({"row": row.row, "url": row.url, "reason": "Could not save this website."})

    return {
        "added": added,
        "skipped": skipped,
        "failed": failed,
        "total_rows": len(raw_rows),
        "limit": limit,
        "current_count": current_count + len(added),
    }


def _normalize_import_url(raw_url: str) -> str:
    value = raw_url.strip()
    if "://" not in value:
        value = f"https://{value}"
    try:
        parsed = urlparse(value)
    except ValueError as exc:
        raise AppError("Invalid URL format.", code="invalid_url") from exc
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise AppError("Invalid URL. Use a valid http:// or https:// website address.", code="invalid_url")
    if parsed.username or parsed.password:
        raise AppError("URLs with embedded credentials are not allowed.", code="invalid_url")
    normalized_host = parsed.hostname.lower()
    if any(character.isspace() for character in normalized_host):
        raise AppError("Invalid URL. The hostname cannot contain spaces.", code="invalid_url")
    try:
        port = parsed.port
    except ValueError as exc:
        raise AppError("Invalid URL port.", code="invalid_url") from exc
    netloc = normalized_host
    if port and not ((parsed.scheme == "https" and port == 443) or (parsed.scheme == "http" and port == 80)):
        netloc = f"{netloc}:{port}"
    normalized = urlunparse(
        (parsed.scheme.lower(), netloc, parsed.path or "", parsed.params, parsed.query, "")
    )
    return normalized


def _canonical_url(url: str) -> str:
    return url.rstrip("/").lower()


def _parse_frequency(value: Any) -> int:
    text = str(value or "").strip().lower()
    if not text:
        return 60
    if text not in FREQUENCIES:
        raise AppError(
            "scan_frequency must be 5, 15, 60, 360, or 1440 minutes (or hourly/daily).",
            code="invalid_frequency",
        )
    return FREQUENCIES[text]


def _parse_notify(value: Any) -> bool:
    text = str(value or "").strip().lower()
    if not text:
        return True
    if text in TRUE_VALUES:
        return True
    if text in FALSE_VALUES:
        return False
    raise AppError("notify_on_critical must be true or false.", code="invalid_notify_value")
