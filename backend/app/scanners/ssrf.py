"""SSRF protection: block private, loopback, link-local, and metadata targets."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

from app.core.config import get_settings
from app.core.exceptions import AppError

BLOCKED_HOSTNAMES = {
    "metadata.google.internal",
    "metadata.google.com",
    "instance-data",
}

# Loopback names allowed only in development / demo mode for local app testing.
LOCAL_DEV_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
}

METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
}
NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")

DEFAULT_BLOCK_MESSAGE = (
    "This target is not allowed for security scanning. "
    "Use a public http/https URL you own. Localhost is only allowed in development mode."
)


class SsrfError(AppError):
    def __init__(self, message: str = DEFAULT_BLOCK_MESSAGE):
        super().__init__(message, status_code=400, code="blocked_target")


def _is_demo_host(hostname: str) -> bool:
    settings = get_settings()
    return settings.is_demo_enabled and hostname.lower() == settings.demo_hostname.lower()


def _allow_local_targets() -> bool:
    """Loopback scans are OK for local MVP testing; never in production."""
    return get_settings().is_demo_enabled and not get_settings().is_production


def normalize_url(raw: str) -> str:
    url = (raw or "").strip()
    if not url:
        raise AppError("Please enter a website URL.", code="invalid_url")
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise AppError("Only http and https URLs can be scanned.", code="invalid_url")
    if not parsed.hostname:
        raise AppError("The URL is missing a hostname.", code="invalid_url")
    if parsed.username or parsed.password:
        raise AppError("URLs with embedded credentials are not allowed.", code="invalid_url")
    return url


def _effective_ip(ip: ipaddress._BaseAddress) -> ipaddress._BaseAddress:
    """Convert IPv4-embedded IPv6 addresses to the address they represent.

    Some development and CI networks use DNS64/NAT64. Python marks the
    well-known NAT64 prefix as reserved, but the embedded IPv4 address still
    determines whether the destination is a private or public network.
    """
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip in NAT64_PREFIX:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def _is_blocked_ip(ip: ipaddress._BaseAddress) -> bool:
    ip = _effective_ip(ip)
    if ip in METADATA_IPS:
        return True
    if ip.is_loopback and _allow_local_targets():
        return False
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def resolve_and_validate_host(hostname: str) -> list[str]:
    hostname = hostname.strip(".").lower()
    if _is_demo_host(hostname):
        return ["demo"]
    if hostname in LOCAL_DEV_HOSTNAMES:
        if _allow_local_targets():
            return ["127.0.0.1"]
        raise SsrfError()
    if hostname in BLOCKED_HOSTNAMES:
        raise SsrfError()
    if hostname.endswith(".local") or hostname.endswith(".internal") or hostname.endswith(".localhost"):
        if hostname.endswith(".localhost") and _allow_local_targets():
            return ["127.0.0.1"]
        raise SsrfError()
    try:
        ip = ipaddress.ip_address(hostname)
        if _is_blocked_ip(ip):
            raise SsrfError()
        return [str(ip)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise AppError(f"Could not resolve hostname '{hostname}'.", code="dns_failure") from exc
    resolved: list[str] = []
    for info in infos:
        addr = info[4][0]
        ip = ipaddress.ip_address(addr)
        if _is_blocked_ip(ip):
            raise SsrfError()
        resolved.append(str(ip))
    if not resolved:
        raise AppError("Hostname did not resolve to a public address.", code="dns_failure")
    return resolved


def validate_scan_target(url: str) -> str:
    normalized = normalize_url(url)
    parsed = urlparse(normalized)
    resolve_and_validate_host(parsed.hostname or "")
    if parsed.port in {22, 25, 3306, 5432, 6379, 11211, 27017}:
        raise SsrfError("This port cannot be scanned.")
    return normalized
