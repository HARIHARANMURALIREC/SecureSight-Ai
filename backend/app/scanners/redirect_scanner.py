from urllib.parse import urlparse

from app.scanners.types import FetchResult, Finding


def scan_redirects(fetch: FetchResult, requested_url: str) -> list[Finding]:
    findings: list[Finding] = []
    requested = urlparse(requested_url if "://" in requested_url else f"https://{requested_url}")
    final = urlparse(fetch.final_url or requested_url)

    if requested.scheme == "http" and final.scheme == "https":
        pass
    elif requested.scheme == "http" and final.scheme != "https":
        findings.append(
            Finding(
                title="HTTP is not redirected to HTTPS",
                category="redirects",
                severity="medium",
                description="The site was reachable over HTTP and did not redirect visitors to HTTPS.",
                evidence=f"Requested {requested.geturl() if requested.scheme else requested_url}; final {fetch.final_url}",
                recommendation="Redirect all HTTP requests to HTTPS with a 301 and enable HSTS after HTTPS is stable.",
                impact="Users who type the HTTP URL remain on an unencrypted connection.",
                fingerprint="redirect:http_to_https_missing",
                affected_component="HTTP redirect",
            )
        )

    if fetch.error_code == "excessive_redirects" or len(fetch.redirect_chain) >= 5:
        findings.append(
            Finding(
                title="Excessive redirect chain",
                category="redirects",
                severity="low",
                description="The scanner followed a long redirect chain, which can hide the true destination and slow clients.",
                evidence=f"Redirect hops: {len(fetch.redirect_chain)}",
                recommendation="Reduce redirects to one hop from HTTP to the canonical HTTPS origin.",
                impact="Clients may fail to load the site; redirect chains can also be abused to obscure destinations.",
                fingerprint="redirect:excessive",
                affected_component="Redirects",
            )
        )

    suspicious = []
    origin_host = (requested.hostname or "").lower()
    for hop in fetch.redirect_chain:
        hop_host = (urlparse(hop).hostname or "").lower()
        if hop_host and origin_host and hop_host != origin_host and not hop_host.endswith("." + origin_host):
            suspicious.append(hop_host)
    if suspicious:
        findings.append(
            Finding(
                title="Redirect crosses to a different hostname",
                category="redirects",
                severity="low",
                description="A redirect hop sent the browser to a different hostname. Confirm this is an intentional canonical domain.",
                evidence=f"Off-host hops: {', '.join(sorted(set(suspicious))[:6])}",
                recommendation="Use a single canonical domain and avoid unexpected third-party redirect hops on the primary URL.",
                impact="Unexpected host changes can indicate an open redirect or a misconfigured CDN/domain move.",
                fingerprint="redirect:cross_host",
                affected_component="Redirects",
            )
        )
    return findings
