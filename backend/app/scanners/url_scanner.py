"""Safe URL fetch with redirect revalidation, timeouts, and size limits."""

from __future__ import annotations

import time
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx

from app.core.config import get_settings
from app.core.exceptions import AppError
from app.scanners.cookie_scanner import parse_set_cookie_headers
from app.scanners.ssrf import normalize_url, validate_scan_target
from app.scanners.types import FetchResult


USER_AGENT = "SecureSightAI/1.0 (+https://securesight.ai; authorized defensive scanner)"


def _header_map(headers: httpx.Headers) -> dict[str, str]:
    return {k.lower(): v for k, v in headers.items()}


def fetch_url(url: str) -> FetchResult:
    settings = get_settings()
    current = validate_scan_target(url)
    parsed = urlparse(current)
    chain: list[str] = []
    last_error: Optional[tuple[str, str]] = None

    timeout = httpx.Timeout(settings.scan_timeout, connect=min(8, settings.scan_timeout))
    limits = httpx.Limits(max_connections=4, max_keepalive_connections=0)

    with httpx.Client(
        timeout=timeout,
        follow_redirects=False,
        verify=True,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
        limits=limits,
    ) as client:
        for _ in range(settings.max_redirects + 1):
            started = time.perf_counter()
            try:
                response = client.get(current)
            except httpx.ConnectTimeout:
                last_error = ("timeout", "Connection timed out while reaching the website.")
                break
            except httpx.ReadTimeout:
                last_error = ("timeout", "The website took too long to respond.")
                break
            except httpx.ConnectError as exc:
                message = str(exc).lower()
                if "ssl" in message or "certificate" in message:
                    last_error = ("ssl_error", "TLS/SSL handshake failed for this website.")
                else:
                    last_error = ("connection_failure", "Could not connect to the website.")
                break
            except httpx.UnsupportedProtocol:
                last_error = ("invalid_url", "Unsupported URL protocol.")
                break
            except httpx.HTTPError:
                last_error = ("connection_failure", "The request failed before a response was received.")
                break

            elapsed_ms = int((time.perf_counter() - started) * 1000)
            headers = _header_map(response.headers)
            content_type = headers.get("content-type", "")
            body = response.content[: settings.max_response_bytes]
            snippet = ""
            if "text" in content_type or "html" in content_type or "json" in content_type:
                snippet = body.decode("utf-8", errors="replace")[: settings.third_party_html_bytes]

            result = FetchResult(
                requested_url=url,
                final_url=str(response.url),
                scheme=urlparse(str(response.url)).scheme,
                host=urlparse(str(response.url)).hostname or parsed.hostname or "",
                status_code=response.status_code,
                elapsed_ms=elapsed_ms,
                content_type=content_type,
                headers=headers,
                cookies=parse_set_cookie_headers(response.headers.get_list("set-cookie")),
                redirect_chain=list(chain),
                body_snippet=snippet,
                server=headers.get("server", ""),
                powered_by=headers.get("x-powered-by", ""),
            )

            if response.is_redirect:
                location = response.headers.get("location")
                if not location:
                    return result
                nxt = urljoin(current, location)
                chain.append(nxt)
                if len(chain) > settings.max_redirects:
                    result.error_code = "excessive_redirects"
                    result.error_message = "The website issued too many redirects."
                    return result
                try:
                    current = validate_scan_target(nxt)
                except AppError as exc:
                    result.error_code = getattr(exc, "code", "blocked_target")
                    result.error_message = str(exc)
                    return result
                continue

            return result

    parsed = urlparse(normalize_url(url))
    return FetchResult(
        requested_url=url,
        final_url=current,
        scheme=parsed.scheme,
        host=parsed.hostname or "",
        error_code=last_error[0] if last_error else "unavailable",
        error_message=last_error[1] if last_error else "The target website is unavailable.",
        redirect_chain=chain,
    )
