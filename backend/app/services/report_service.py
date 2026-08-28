from fpdf import FPDF
from sqlalchemy.orm import Session

from app.models import AiAnalysis, Scan, Vulnerability


def _pdf_text(value: object) -> str:
    text = "" if value is None else str(value)
    replacements = {
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2013": "-",
        "\u2014": "-",
        "\u2022": "-",
        "\u00a0": " ",
        "\u2026": "...",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    return text.encode("latin-1", "replace").decode("latin-1")


class ReportPDF(FPDF):
    def header(self) -> None:
        self.set_fill_color(7, 10, 15)
        self.rect(0, 0, 210, 22, "F")
        self.set_xy(self.l_margin, 7)
        self.set_text_color(34, 211, 238)
        self.set_font("Helvetica", "B", 14)
        self._block("SecureSight AI", h=6)
        self.set_text_color(148, 163, 184)
        self.set_font("Helvetica", "", 9)
        self._block("Scan. Monitor. Understand. Fix.", h=5)
        self.ln(8)

    def footer(self) -> None:
        self.set_y(-18)
        self.set_x(self.l_margin)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(100, 116, 139)
        self._block(
            "This assessment performs non-destructive security posture checks. "
            "Only scan websites you own or are authorized to assess. Page "
            + str(self.page_no()),
            h=4,
        )

    def _block(self, text: str, h: float = 6) -> None:
        self.multi_cell(0, h, _pdf_text(text), new_x="LMARGIN", new_y="NEXT")


def build_report_pdf(db: Session, scan: Scan) -> bytes:
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    analyses = {a.vulnerability_id: a for a in db.query(AiAnalysis).filter(AiAnalysis.scan_id == scan.id).all()}
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for v in vulns:
        counts[v.severity] = counts.get(v.severity, 0) + 1

    pdf = ReportPDF()
    pdf.set_auto_page_break(auto=True, margin=22)
    pdf.add_page()
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 16)
    pdf._block("Website Security Assessment", h=10)

    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(51, 65, 85)
    score = int(scan.score) if scan.score is not None else "n/a"
    pdf._block(f"Website: {scan.url}")
    pdf._block(f"Scan date: {(scan.completed_at or scan.started_at).strftime('%d %b %Y %H:%M UTC')}")
    pdf._block(f"Security score: {score} / 100 ({scan.grade or ''})")
    pdf._block(f"Scan type: {scan.scan_type}  |  Scanner: {scan.scanner_version}")
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 13)
    pdf.set_text_color(8, 47, 73)
    pdf._block("Executive summary", h=8)
    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(51, 65, 85)
    open_high = counts["critical"] + counts["high"]
    pdf._block(
        f"SecureSight AI performed a non-destructive posture assessment of this URL. "
        f"The overall score is {score}/100 ({scan.grade or 'n/a'}). "
        f"There are {len(vulns)} unique findings, including {open_high} critical or high-severity items."
    )
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 13)
    pdf._block("Severity breakdown", h=8)
    pdf.set_font("Helvetica", "", 11)
    pdf._block(", ".join(f"{k}: {v}" for k, v in counts.items()))
    pdf.ln(2)

    pdf.set_font("Helvetica", "B", 13)
    pdf._block("Findings", h=8)
    for vuln in vulns:
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(15, 23, 42)
        pdf._block(f"{vuln.severity.upper()} - {vuln.title}")
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(51, 65, 85)
        pdf._block(vuln.description, h=5)
        pdf._block(f"Evidence: {vuln.evidence}", h=5)
        pdf._block(f"Recommendation: {vuln.recommendation}", h=5)
        analysis = analyses.get(vuln.id)
        if analysis:
            pdf._block(f"AI remediation: {analysis.remediation[:500]}", h=5)
        pdf.ln(2)

    pdf.set_font("Helvetica", "B", 13)
    pdf.set_text_color(8, 47, 73)
    pdf._block("Scan methodology", h=8)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(51, 65, 85)
    pdf._block(
        "SecureSight performs safe GET/HEAD requests with strict timeouts, redirect limits, "
        "and SSRF protections. Modules inspect HTTPS availability, TLS certificate metadata, "
        "security headers, cookie flags (names and attributes only), redirects, and information-disclosure headers. "
        "The scanner does not attempt exploitation, credential attacks, or denial of service.",
        h=5,
    )
    pdf.ln(3)
    pdf.set_font("Helvetica", "I", 9)
    pdf._block(
        "Disclaimer: This assessment performs non-destructive security posture checks. "
        "Only scan websites you own or are authorized to assess. Findings are configuration signals, not proof of exploitability.",
        h=5,
    )

    return bytes(pdf.output())


def build_report_html(db: Session, scan: Scan) -> str:
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    items = "".join(
        f"<section><h3>{_escape(v.severity.upper())} — {_escape(v.title)}</h3><p>{_escape(v.description)}</p>"
        f"<pre>{_escape(v.evidence)}</pre><p><strong>Fix:</strong> {_escape(v.recommendation)}</p></section>"
        for v in vulns
    )
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>SecureSight Report</title>
<style>body{{font-family:sans-serif;background:#070A0F;color:#E5E7EB;padding:32px;}}
pre{{background:#111827;padding:12px;}} h1{{color:#22D3EE}}</style></head>
<body><h1>SecureSight AI</h1><p>{_escape(scan.url)}</p><p>Score: {scan.score} / 100</p>
<p>This assessment performs non-destructive security posture checks. Only scan websites you own or are authorized to assess.</p>
{items}</body></html>"""


def _escape(value: object) -> str:
    text = "" if value is None else str(value)
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )
