from __future__ import annotations

import json
import logging
import re
from typing import Optional

import httpx

from app.ai.fallback import AiStructuredResult, fallback_for_finding
from app.ai.prompts import (
    SYSTEM_PROMPT,
    coach_prompt,
    copilot_user_prompt,
    explain_simple_prompt,
    finding_user_prompt,
    third_party_explanation_prompt,
)
from app.core.config import get_settings
from app.core.logging import log_event

logger = logging.getLogger(__name__)

# Groq retired these IDs on 16 Aug 2026; calling them returns 404.
RETIRED_MODELS = {
    "llama-3.3-70b-versatile",
    "llama-3.1-8b-instant",
    "llama-3.1-70b-versatile",
    "mixtral-8x7b-32768",
}

REPLACEMENT_MODELS = (
    "openai/gpt-oss-20b",
    "openai/gpt-oss-120b",
    "qwen/qwen3.6-27b",
)


def analyze_finding(finding: dict, stack_hint: Optional[str] = None) -> AiStructuredResult:
    payload = {**finding, "stack_hint": stack_hint}
    result = _complete(finding_user_prompt(payload))
    if result:
        result.source = "groq"
        return result
    log_event(logger, "ai fallback used", reason="finding_analysis")
    return fallback_for_finding(
        finding.get("fingerprint", ""),
        finding.get("title", "Security finding"),
        finding.get("recommendation", ""),
        finding.get("impact", ""),
        stack_hint,
    )


def copilot_answer(question: str, context: str) -> AiStructuredResult:
    result = _complete(copilot_user_prompt(question, context))
    if result:
        result.source = "groq"
        return result
    log_event(logger, "ai fallback used", reason="copilot")
    return AiStructuredResult(
        summary=_heuristic_copilot(question, context),
        severity_explanation="Prioritize Critical and High findings first; they reduce the score the most.",
        impact="Open high-severity issues typically involve transport security or missing high-value headers such as CSP.",
        root_cause="See the latest scan findings in your SecureSight dashboard.",
        remediation="Fix Critical and High items, then rescan to verify the score improves.",
        code_example="",
        verification_steps="Use Quick Scan or Scan Now after deploying header/TLS changes.",
        source="fallback",
        fallback_notice="AI analysis temporarily unavailable. Showing standard remediation guidance.",
    )


def explain_finding_simply(finding: dict) -> AiStructuredResult:
    result = _complete(explain_simple_prompt(finding))
    if result:
        result.source = "groq"
        return result
    log_event(logger, "ai fallback used", reason="explain_simple")
    base = fallback_for_finding(
        finding.get("fingerprint", ""),
        finding.get("title", "Security finding"),
        finding.get("recommendation", ""),
        finding.get("impact", ""),
        None,
    )
    return AiStructuredResult(
        summary=_plain_rewrite(base.summary or finding.get("title", "")),
        severity_explanation=_plain_rewrite(base.severity_explanation or finding.get("severity", "")),
        impact=_plain_rewrite(base.impact or finding.get("impact", "")),
        root_cause=_plain_rewrite(base.root_cause),
        remediation=_plain_rewrite(base.remediation or finding.get("recommendation", "")),
        code_example="",
        verification_steps="After your developer or host makes the change, run Quick Scan again in SecureSight.",
        source="fallback",
        fallback_notice="AI analysis temporarily unavailable. Showing a simplified standard explanation.",
    )


def coach_plan(scan_summary: str, priority: dict) -> AiStructuredResult:
    result = _complete(coach_prompt(scan_summary, priority))
    if result:
        result.source = "groq"
        return result
    log_event(logger, "ai fallback used", reason="coach")
    title = priority.get("title") or "top finding"
    return AiStructuredResult(
        summary=f"Let's fix your highest-priority issue first: {title}.",
        severity_explanation=f"Severity: {priority.get('severity', 'unknown')}.",
        impact=priority.get("impact") or "This issue is lowering your security score.",
        root_cause=priority.get("description") or "",
        remediation=(
            f"1. Open the finding details and read the recommended fix.\n"
            f"2. Apply the safe configuration change: {priority.get('recommendation') or 'follow the recommendation'}.\n"
            f"3. Mark the alert as Fixing, deploy the change, then rescan to verify."
        ),
        code_example="",
        verification_steps="Use Scan Now or Quick Scan after the change and confirm the finding is gone.",
        source="fallback",
        fallback_notice="AI coaching temporarily unavailable. Showing a standard guided plan.",
    )


def explain_third_party_risk(payload: dict) -> AiStructuredResult:
    result = _complete(third_party_explanation_prompt(payload))
    if result:
        result.source = "groq"
        return result
    detected = int(payload.get("detected_count") or 0)
    assessed = int(payload.get("assessed_count") or 0)
    vendor_score = payload.get("vendor_risk_score")
    if not detected:
        summary = "Your page did not load any detected third-party services, so there is no inherited vendor exposure in this scan."
    elif not assessed:
        summary = f"Your site loads {detected} third-party service(s), but their security posture could not be verified during this scan."
    else:
        weak = sum(1 for domain in payload.get("domains", []) if domain.get("issues"))
        summary = (
            f"Your site loads {detected} third-party service(s). "
            f"{weak} have configuration issues or need review. "
            f"The separate vendor risk score is {vendor_score}/100."
        )
    return AiStructuredResult(
        summary=summary,
        severity_explanation="Vendor risk is assessed separately from your site's own score.",
        impact="A weak external service can affect visitors even when your own website is configured well.",
        root_cause="Third-party scripts, styles, frames, or widgets are outside your direct security boundary.",
        remediation="Review the listed vendors, remove services you do not need, and require HTTPS, valid TLS, and security documentation from remaining vendors.",
        code_example="",
        verification_steps="Run the website scan again after changing the third-party services.",
        source="fallback",
        fallback_notice="AI analysis temporarily unavailable. Showing a standard third-party risk explanation.",
    )


def _plain_rewrite(text: str) -> str:
    value = (text or "").strip()
    if not value:
        return "This is a configuration issue on your website that SecureSight flagged for review."
    return value


def _models_to_try(settings) -> list[str]:
    preferred = (settings.groq_model or "").strip()
    models: list[str] = []
    if preferred and preferred not in RETIRED_MODELS:
        models.append(preferred)
    for model in REPLACEMENT_MODELS:
        if model not in models:
            models.append(model)
    return models


def _complete(user_prompt: str) -> Optional[AiStructuredResult]:
    settings = get_settings()
    if not settings.groq_api_key:
        return None
    last_error = "no_model"
    for model in _models_to_try(settings):
        result, last_error = _complete_with_model(settings, model, user_prompt)
        if result:
            return result
        if last_error == "rate_limit":
            continue
        if last_error in {"http_404", "http_400"}:
            continue
        if last_error == "timeout":
            continue
    log_event(logger, "ai request failed", reason=last_error)
    return None


def _complete_with_model(settings, model: str, user_prompt: str) -> tuple[Optional[AiStructuredResult], str]:
    body = {
        "model": model,
        "temperature": 0.2,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    try:
        with httpx.Client(timeout=settings.groq_timeout_seconds) as client:
            response = client.post(
                settings.groq_api_url,
                headers={
                    "Authorization": f"Bearer {settings.groq_api_key}",
                    "Content-Type": "application/json",
                },
                json=body,
            )
        if response.status_code == 429:
            log_event(logger, "ai request failed", reason="rate_limit", model=model)
            return None, "rate_limit"
        if response.status_code >= 400:
            log_event(
                logger,
                "ai request failed",
                status=response.status_code,
                model=model,
                detail=response.text[:240],
            )
            return None, f"http_{response.status_code}"
        payload = response.json()
        message = payload["choices"][0]["message"]
        content = message.get("content") or ""
        if isinstance(content, list):
            content = "".join(
                part.get("text", "") if isinstance(part, dict) else str(part) for part in content
            )
        parsed = _extract_json(content)
        result = AiStructuredResult.model_validate(parsed)
        log_event(logger, "ai request succeeded", model=model)
        return result, "ok"
    except httpx.TimeoutException:
        log_event(logger, "ai request failed", reason="timeout", model=model)
        return None, "timeout"
    except Exception as exc:
        log_event(logger, "ai request failed", reason=type(exc).__name__, model=model)
        return None, type(exc).__name__


def _extract_json(text: str) -> dict:
    text = (text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?", "", text).strip()
        text = re.sub(r"```$", "", text).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            return json.loads(text[start : end + 1])
        raise


def _heuristic_copilot(question: str, context: str) -> str:
    q = question.lower()
    if "score" in q and ("low" in q or "why" in q):
        return (
            "Your score starts at 100 and drops for each unique finding (Critical -25, High -15, Medium -8, Low -3, Info -1). "
            "Fix the highest-severity open issues first, then rescan. Latest context:\n"
            + context[:1500]
        )
    if "first" in q or "priorit" in q:
        return "Fix Critical findings, then High (especially missing CSP, invalid TLS, and HTTPS issues). Medium headers and cookie flags come next.\n" + context[:1200]
    return (
        "I can help explain authorized SecureSight findings. "
        "AI is temporarily unavailable, so this is standard guidance based on your latest scans:\n"
        + (context[:1800] or "No scan context is available yet. Run a Quick Scan first.")
    )
