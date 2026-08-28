"""DNS email posture: SPF / DMARC / common DKIM selectors (read-only DNS)."""

from __future__ import annotations

import dns.exception
import dns.resolver

from app.scanners.types import Finding

COMMON_DKIM_SELECTORS = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "s2",
    "mail",
    "dkim",
)


def scan_dns_email(hostname: str) -> list[Finding]:
    host = (hostname or "").strip(".").lower()
    if not host or host == "localhost" or host.endswith(".local") or host.endswith(".localhost"):
        return []
    # apex for subdomains: mail.example.com -> example.com for DMARC/SPF norms
    parts = host.split(".")
    apex = ".".join(parts[-2:]) if len(parts) >= 2 else host
    findings: list[Finding] = []

    spf = _txt_records(apex)
    spf_record = next((r for r in spf if r.lower().startswith("v=spf1")), None)
    if not spf_record:
        findings.append(
            Finding(
                title="SPF record missing",
                category="dns_email",
                severity="medium",
                description="No SPF TXT record was found on the apex domain. Receiving mail servers cannot verify which hosts may send mail for this domain.",
                evidence=f"TXT lookup for {apex}: no v=spf1 record",
                recommendation="Publish an SPF TXT record on the apex domain listing your authorized mail senders.",
                impact="Spoofed email from your domain is easier; deliverability and brand trust suffer.",
                fingerprint="dns:spf_missing",
                affected_component=f"DNS TXT {apex}",
            )
        )
    elif "+all" in spf_record.lower().replace(" ", ""):
        findings.append(
            Finding(
                title="SPF policy is overly permissive",
                category="dns_email",
                severity="high",
                description="The SPF record ends with +all, which effectively authorizes any host to send mail as this domain.",
                evidence=spf_record[:240],
                recommendation="Replace +all with ~all or -all after listing legitimate senders.",
                impact="Attackers can send mail that passes weak SPF checks using your domain name.",
                fingerprint="dns:spf_permissive",
                affected_component=f"DNS TXT {apex}",
            )
        )

    dmarc_name = f"_dmarc.{apex}"
    dmarc_txt = _txt_records(dmarc_name)
    dmarc = next((r for r in dmarc_txt if "v=dmarc1" in r.lower()), None)
    if not dmarc:
        findings.append(
            Finding(
                title="DMARC record missing",
                category="dns_email",
                severity="medium",
                description="No DMARC policy was found. Receivers have no instruction on how to handle SPF/DKIM failures for this domain.",
                evidence=f"TXT lookup for {dmarc_name}: not found",
                recommendation="Publish _dmarc.<domain> with at least v=DMARC1; p=none and monitor, then move to quarantine/reject.",
                impact="Domain spoofing is harder to detect and stop at receiving servers.",
                fingerprint="dns:dmarc_missing",
                affected_component=dmarc_name,
            )
        )
    else:
        lower = dmarc.lower().replace(" ", "")
        if "p=none" in lower:
            findings.append(
                Finding(
                    title="DMARC policy is monitor-only",
                    category="dns_email",
                    severity="low",
                    description="DMARC is present but set to p=none, so failing messages are not quarantined or rejected.",
                    evidence=dmarc[:240],
                    recommendation="After reviewing aggregate reports, raise the policy to p=quarantine or p=reject.",
                    impact="Spoofed mail may still reach inboxes while you only collect reports.",
                    fingerprint="dns:dmarc_none",
                    affected_component=dmarc_name,
                )
            )

    dkim_hits = []
    for selector in COMMON_DKIM_SELECTORS:
        name = f"{selector}._domainkey.{apex}"
        records = _txt_records(name)
        if any("v=dkim1" in r.lower() or "p=" in r.lower() for r in records):
            dkim_hits.append(selector)
    if not dkim_hits:
        findings.append(
            Finding(
                title="No common DKIM selectors found",
                category="dns_email",
                severity="low",
                description="Checked common DKIM selectors and found none. DKIM may still exist under a custom selector.",
                evidence=f"Checked: {', '.join(COMMON_DKIM_SELECTORS)}",
                recommendation="Enable DKIM at your mail provider and publish the selector TXT record they provide.",
                impact="Without DKIM, DMARC alignment is harder and spoof resistance is weaker.",
                fingerprint="dns:dkim_not_found",
                affected_component=f"_domainkey.{apex}",
            )
        )

    return findings


def _txt_records(name: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=4.0)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    except Exception:
        return []
    out: list[str] = []
    for rdata in answers:
        try:
            parts = [p.decode("utf-8", "ignore") if isinstance(p, bytes) else str(p) for p in rdata.strings]
            out.append("".join(parts))
        except Exception:
            out.append(str(rdata))
    return out
