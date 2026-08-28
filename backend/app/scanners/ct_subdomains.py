"""Read-only subdomain discovery via public Certificate Transparency (crt.sh)."""

from __future__ import annotations

import logging
import re
from urllib.parse import urlparse

import httpx

from app.core.config import get_settings
from app.scanners.ssrf import resolve_and_validate_host, SsrfError
from app.core.exceptions import AppError

logger = logging.getLogger(__name__)

MAX_SUBDOMAINS = 40


def discover_subdomains(domain: str) -> list[dict]:
    apex = _apex(domain)
    if not apex:
        raise AppError("Enter a valid domain.", code="invalid_url")
    if apex.endswith(".local") or apex.endswith(".localhost"):
        raise AppError("Local domains cannot be looked up in CT logs.", code="blocked_target")

    settings = get_settings()
    url = f"https://crt.sh/?q=%25.{apex}&output=json"
    names: set[str] = set()
    try:
        with httpx.Client(timeout=min(20, settings.scan_timeout + 10), follow_redirects=True) as client:
            response = client.get(url, headers={"User-Agent": "SecureSightAI/1.0 (authorized defensive scanner)"})
        if response.status_code >= 400:
            raise AppError("Could not query public CT logs right now. Try again later.", code="ct_unavailable")
        data = response.json()
        if not isinstance(data, list):
            data = []
        for row in data:
            raw = str(row.get("name_value") or "")
            for part in raw.split("\n"):
                host = part.strip().lower().lstrip("*.")
                if _is_under_apex(host, apex):
                    names.add(host)
    except AppError:
        raise
    except Exception as exc:
        logger.info("ct lookup failed: %s", type(exc).__name__)
        raise AppError("Could not query public CT logs right now. Try again later.", code="ct_unavailable") from exc

    ranked = sorted(names, key=lambda h: (h.count("."), h))
    out: list[dict] = []
    for host in ranked[:MAX_SUBDOMAINS]:
        scannable = False
        block_reason = None
        try:
            resolve_and_validate_host(host)
            scannable = True
        except SsrfError:
            block_reason = "blocked_private_or_local"
        except AppError as exc:
            block_reason = exc.code
        out.append({"hostname": host, "scannable": scannable, "block_reason": block_reason})
    return out


def _apex(domain: str) -> str:
    value = (domain or "").strip().lower()
    if "://" in value:
        value = urlparse(value).hostname or ""
    value = value.strip(".")
    if not value or not re.match(r"^[a-z0-9.-]+$", value):
        return ""
    parts = value.split(".")
    if len(parts) < 2:
        return ""
    return ".".join(parts[-2:]) if len(parts) >= 2 else value


def _is_under_apex(host: str, apex: str) -> bool:
    return host == apex or host.endswith("." + apex)
