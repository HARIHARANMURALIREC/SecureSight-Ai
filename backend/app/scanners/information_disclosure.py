from app.scanners.types import FetchResult, Finding

GENERIC_SERVERS = {"cloudflare", "nginx", "apache", "amazons3", "gse", "ecs", "istio-envoy"}


def scan_information_disclosure(fetch: FetchResult) -> list[Finding]:
    findings: list[Finding] = []
    server = (fetch.server or fetch.headers.get("server", "")).strip()
    powered = (fetch.powered_by or fetch.headers.get("x-powered-by", "")).strip()

    if powered:
        findings.append(
            Finding(
                title="Technology information disclosure",
                category="information_disclosure",
                severity="informational",
                description=(
                    "The X-Powered-By header reveals application stack details. "
                    "This is not a vulnerability by itself, but it helps attackers fingerprint the stack."
                ),
                evidence=f"X-Powered-By: {powered}",
                recommendation="Remove X-Powered-By (for example, disable x-powered-by in Express or equivalent).",
                impact="Reveals framework hints that can be used to prioritize known-issue research. It does not mean the site is exploitable.",
                fingerprint="info:x_powered_by",
                affected_component="X-Powered-By",
            )
        )

    if server and _looks_versioned(server):
        findings.append(
            Finding(
                title="Server version disclosed",
                category="information_disclosure",
                severity="low",
                description=(
                    "The Server header includes version information. "
                    "Disclosure alone is not a vulnerability, but specific versions make it easier to map public advisories."
                ),
                evidence=f"Server: {server}",
                recommendation="Configure the web server to emit a generic Server token or omit version numbers.",
                impact="Helps an assessor (or attacker) identify likely software versions. It does not confirm a weakness.",
                fingerprint="info:server_version",
                affected_component="Server",
            )
        )
    elif server and server.lower() not in GENERIC_SERVERS:
        # Generic tokens are fine; skip noise.
        pass

    return findings


def _looks_versioned(server: str) -> bool:
    return any(ch.isdigit() for ch in server) and ("/" in server or server.lower() not in GENERIC_SERVERS)
