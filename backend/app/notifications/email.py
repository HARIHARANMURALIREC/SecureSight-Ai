from __future__ import annotations

import html
import logging
from typing import Optional

import httpx

from app.core.config import get_settings
from app.core.logging import log_event

logger = logging.getLogger(__name__)


def send_security_alert(
    to_email: str,
    website_name: str,
    website_url: str,
    severity: str,
    issue: str,
    current_score: Optional[float],
    previous_score: Optional[float],
    explanation: str,
    details_path: str,
    fix_path: Optional[str] = None,
) -> bool:
    settings = get_settings()
    if not settings.resend_api_key:
        log_event(logger, "email skipped", reason="missing_api_key")
        return False
    recipient = _delivery_address(to_email, settings)
    sender = _from_header(settings)
    details = f"{settings.frontend_url}{details_path}"
    fix = f"{settings.frontend_url}{fix_path}" if fix_path else details
    score_line = f"{int(current_score)} / 100" if current_score is not None else "n/a"
    prev_line = f"{int(previous_score)} / 100" if previous_score is not None else "n/a"
    subject_issue = issue.strip() or "Security change"
    subject_site = website_name.strip() or "monitored site"
    html_body = _html_email(
        website_name=website_name,
        website_url=website_url,
        severity=severity,
        issue=issue,
        score_line=score_line,
        prev_line=prev_line,
        explanation=explanation,
        details=details,
        fix=fix,
    )
    payload: dict = {
        "from": sender,
        "to": [recipient],
        "subject": f"SecureSight AI · {subject_site}: {subject_issue}",
        "html": html_body,
    }
    if settings.email_reply_to:
        payload["reply_to"] = [settings.email_reply_to]
    return _post_resend(payload, recipient)


def send_test_email(to_email: str) -> tuple[bool, str]:
    settings = get_settings()
    if not settings.resend_api_key:
        return False, "RESEND_API_KEY is not set."
    recipient = _delivery_address(to_email, settings)
    payload: dict = {
        "from": _from_header(settings),
        "to": [recipient],
        "subject": "SecureSight AI test email",
        "html": (
            "<p>This is a SecureSight AI test alert.</p>"
            "<p>If you received this, Resend delivery is working.</p>"
        ),
    }
    if settings.email_reply_to:
        payload["reply_to"] = [settings.email_reply_to]
    ok = _post_resend(payload, recipient)
    if ok:
        return True, f"Sent to {recipient}."
    return False, "Resend rejected the message. Check backend logs."


def send_scan_complete_email(
    to_email: str,
    *,
    website_label: str,
    website_url: str,
    score: Optional[float],
    grade: Optional[str],
    top_issues: list[str],
    scan_path: str,
    coach_path: str,
) -> bool:
    settings = get_settings()
    if not settings.resend_api_key:
        return False
    recipient = _delivery_address(to_email, settings)
    score_txt = f"{int(score)} / 100 · {grade or ''}" if score is not None else (grade or "completed")
    issues_html = "".join(f"<li style='margin:4px 0;'>{_esc(item)}</li>" for item in top_issues[:3]) or "<li>No open findings.</li>"
    details = f"{settings.frontend_url}{scan_path}"
    coach = f"{settings.frontend_url}{coach_path}"
    html_body = f"""<!DOCTYPE html>
<html><body style="margin:0;background:#070A0F;color:#E5E7EB;font-family:Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#070A0F;padding:32px 0;">
    <tr><td align="center">
      <table width="560" cellpadding="0" cellspacing="0" style="background:#10161F;border:1px solid #1F2937;border-radius:16px;padding:32px;">
        <tr><td>
          <div style="color:#22D3EE;font-size:12px;letter-spacing:2px;text-transform:uppercase;">SecureSight AI</div>
          <h1 style="color:#F8FAFC;font-size:22px;margin:12px 0 8px;">Scan complete</h1>
          <p style="color:#94A3B8;">Your authorized assessment finished.</p>
          <p><strong style="color:#F8FAFC;">Target</strong><br>{_esc(website_label)}<br>
          <span style="color:#67E8F9;">{_esc(website_url)}</span></p>
          <p><strong style="color:#F8FAFC;">Score</strong><br>{_esc(score_txt)}</p>
          <p><strong style="color:#F8FAFC;">Top risks</strong></p>
          <ul style="color:#CBD5E1;padding-left:18px;">{issues_html}</ul>
          <p>
            <a href="{_esc(details)}" style="display:inline-block;background:#22D3EE;color:#082F49;text-decoration:none;padding:10px 16px;border-radius:8px;font-weight:700;margin-right:8px;">View results</a>
            <a href="{_esc(coach)}" style="display:inline-block;border:1px solid #22D3EE;color:#22D3EE;text-decoration:none;padding:10px 16px;border-radius:8px;font-weight:700;">Start coach</a>
          </p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>"""
    payload: dict = {
        "from": _from_header(settings),
        "to": [recipient],
        "subject": f"SecureSight AI · Scan complete: {website_label}",
        "html": html_body,
    }
    if settings.email_reply_to:
        payload["reply_to"] = [settings.email_reply_to]
    return _post_resend(payload, recipient)


def send_digest_email(
    to_email: str,
    *,
    user_name: str,
    frequency: str,
    average_score: Optional[float],
    open_high: int,
    open_total: int,
    tls_lines: list[str],
    top_issues: list[str],
    improved: list[str],
) -> bool:
    settings = get_settings()
    if not settings.resend_api_key:
        return False
    recipient = _delivery_address(to_email, settings)
    score_txt = f"{average_score}" if average_score is not None else "n/a"
    issues = "".join(f"<li>{_esc(i)}</li>" for i in top_issues) or "<li>No open issues.</li>"
    tls = "".join(f"<li>{_esc(i)}</li>" for i in tls_lines) or "<li>No TLS expiry data yet.</li>"
    wins = "".join(f"<li>{_esc(i)}</li>" for i in improved) or "<li>Keep scanning to track improvements.</li>"
    dash = f"{settings.frontend_url}/dashboard"
    html_body = f"""<!DOCTYPE html>
<html><body style="margin:0;background:#070A0F;color:#E5E7EB;font-family:Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#070A0F;padding:32px 0;">
    <tr><td align="center">
      <table width="560" cellpadding="0" cellspacing="0" style="background:#10161F;border:1px solid #1F2937;border-radius:16px;padding:32px;">
        <tr><td>
          <div style="color:#22D3EE;font-size:12px;letter-spacing:2px;text-transform:uppercase;">SecureSight AI</div>
          <h1 style="color:#F8FAFC;font-size:22px;margin:12px 0 8px;">{_esc(frequency.title())} security digest</h1>
          <p style="color:#94A3B8;">Hi {_esc(user_name)}, here is your security posture snapshot.</p>
          <p><strong style="color:#F8FAFC;">Average score</strong> {_esc(score_txt)} · <strong>Open issues</strong> {_esc(open_total)} ({_esc(open_high)} high/critical)</p>
          <p><strong style="color:#F8FAFC;">Top open issues</strong></p><ul style="color:#CBD5E1;">{issues}</ul>
          <p><strong style="color:#F8FAFC;">TLS countdown</strong></p><ul style="color:#CBD5E1;">{tls}</ul>
          <p><strong style="color:#F8FAFC;">Looking good</strong></p><ul style="color:#CBD5E1;">{wins}</ul>
          <p><a href="{_esc(dash)}" style="display:inline-block;background:#22D3EE;color:#082F49;text-decoration:none;padding:10px 16px;border-radius:8px;font-weight:700;">Open dashboard</a></p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>"""
    payload: dict = {
        "from": _from_header(settings),
        "to": [recipient],
        "subject": f"SecureSight AI · Your {frequency} security digest",
        "html": html_body,
    }
    if settings.email_reply_to:
        payload["reply_to"] = [settings.email_reply_to]
    return _post_resend(payload, recipient)


def send_nudge_email(
    to_email: str,
    *,
    website_name: str,
    issue: str,
    severity: str,
    age_days: int,
    explanation: str,
    details_path: str,
    coach_path: str,
) -> bool:
    settings = get_settings()
    if not settings.resend_api_key:
        return False
    recipient = _delivery_address(to_email, settings)
    details = f"{settings.frontend_url}{details_path}"
    coach = f"{settings.frontend_url}{coach_path}"
    html_body = f"""<!DOCTYPE html>
<html><body style="margin:0;background:#070A0F;color:#E5E7EB;font-family:Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#070A0F;padding:32px 0;">
    <tr><td align="center">
      <table width="560" cellpadding="0" cellspacing="0" style="background:#10161F;border:1px solid #1F2937;border-radius:16px;padding:32px;">
        <tr><td>
          <div style="color:#22D3EE;font-size:12px;letter-spacing:2px;text-transform:uppercase;">SecureSight AI</div>
          <h1 style="color:#F8FAFC;font-size:22px;margin:12px 0 8px;">Friendly reminder</h1>
          <p style="color:#94A3B8;">A high-priority issue is still open after {_esc(age_days)} days.</p>
          <p><strong style="color:#F8FAFC;">Website</strong><br>{_esc(website_name)}</p>
          <p><strong style="color:#F8FAFC;">Issue</strong><br>{_esc(issue)} ({_esc(severity)})</p>
          <p style="color:#CBD5E1;">{_esc(explanation)}</p>
          <p>
            <a href="{_esc(details)}" style="display:inline-block;background:#22D3EE;color:#082F49;text-decoration:none;padding:10px 16px;border-radius:8px;font-weight:700;margin-right:8px;">Open issue</a>
            <a href="{_esc(coach)}" style="display:inline-block;border:1px solid #22D3EE;color:#22D3EE;text-decoration:none;padding:10px 16px;border-radius:8px;font-weight:700;">Coach me</a>
          </p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>"""
    payload: dict = {
        "from": _from_header(settings),
        "to": [recipient],
        "subject": f"SecureSight AI · Still open ({age_days}d): {issue}",
        "html": html_body,
    }
    if settings.email_reply_to:
        payload["reply_to"] = [settings.email_reply_to]
    return _post_resend(payload, recipient)


def _from_header(settings) -> str:
    return f"{settings.email_from_name} <{settings.email_from}>"


def _delivery_address(to_email: str, settings) -> str:
    if settings.email_force_to:
        return settings.email_force_to
    if settings.email_reply_to and (not to_email or to_email.endswith(".local")):
        return settings.email_reply_to
    return to_email


def _post_resend(payload: dict, recipient: str) -> bool:
    settings = get_settings()
    try:
        with httpx.Client(timeout=15) as client:
            response = client.post(
                "https://api.resend.com/emails",
                headers={"Authorization": f"Bearer {settings.resend_api_key}", "Content-Type": "application/json"},
                json=payload,
            )
        if response.status_code >= 400:
            log_event(logger, "email failed", status=response.status_code, detail=response.text[:300])
            return False
        log_event(logger, "email sent", to_domain=recipient.split("@")[-1], status=response.status_code)
        return True
    except Exception as exc:
        log_event(logger, "email failed", reason=type(exc).__name__)
        return False


def _esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _html_email(**kwargs) -> str:
    return f"""<!DOCTYPE html>
<html><body style="margin:0;background:#070A0F;color:#E5E7EB;font-family:Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#070A0F;padding:32px 0;">
    <tr><td align="center">
      <table width="560" cellpadding="0" cellspacing="0" style="background:#10161F;border:1px solid #1F2937;border-radius:16px;padding:32px;">
        <tr><td>
          <div style="color:#22D3EE;font-size:12px;letter-spacing:2px;text-transform:uppercase;">SecureSight AI</div>
          <h1 style="color:#F8FAFC;font-size:22px;margin:12px 0 8px;">Security Alert</h1>
          <p style="color:#94A3B8;margin:0 0 24px;">Authorized defensive monitoring detected a meaningful change.</p>
          <p><strong style="color:#F8FAFC;">Website</strong><br>{_esc(kwargs['website_name'])}<br>
          <span style="color:#67E8F9;">{_esc(kwargs['website_url'])}</span></p>
          <p><strong style="color:#F8FAFC;">Severity</strong><br>{_esc(kwargs['severity'].upper())}</p>
          <p><strong style="color:#F8FAFC;">Issue</strong><br>{_esc(kwargs['issue'])}</p>
          <p><strong style="color:#F8FAFC;">Current security score</strong> {_esc(kwargs['score_line'])}<br>
          <strong style="color:#F8FAFC;">Previous security score</strong> {_esc(kwargs['prev_line'])}</p>
          <p style="color:#CBD5E1;">{_esc(kwargs['explanation'])}</p>
          <p>
            <a href="{_esc(kwargs['details'])}" style="display:inline-block;background:#22D3EE;color:#082F49;text-decoration:none;padding:10px 16px;border-radius:8px;font-weight:700;margin-right:8px;">View Security Details</a>
            <a href="{_esc(kwargs['fix'])}" style="display:inline-block;border:1px solid #22D3EE;color:#22D3EE;text-decoration:none;padding:10px 16px;border-radius:8px;font-weight:700;">View AI Fix</a>
          </p>
          <p style="color:#64748B;font-size:12px;margin-top:32px;">This assessment performs non-destructive security posture checks. Only scan websites you own or are authorized to assess.</p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>"""
