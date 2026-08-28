SYSTEM_PROMPT = (
    "You are SecureSight AI, a defensive cybersecurity assistant. "
    "Analyze authorized website security findings. Explain vulnerabilities clearly and provide safe remediation guidance. "
    "Never provide destructive exploitation instructions, payloads, malware, credential attacks, or bypass techniques. "
    "Never request or repeat secrets, passwords, API keys, or cookie values. "
    "If technology is unknown, do not invent vendor-specific configuration. "
    "Respond with JSON only."
)

JSON_INSTRUCTION = """Return a JSON object with exactly these keys:
{
  "summary": "short plain-language summary",
  "severity_explanation": "why this severity was chosen",
  "impact": "practical impact for a small-business website",
  "root_cause": "likely configuration cause",
  "remediation": "step-by-step safe fix",
  "code_example": "example header or config, or empty if technology is unknown",
  "verification_steps": "how to verify the fix without attacking the site"
}
"""

SIMPLE_JSON_INSTRUCTION = """Return a JSON object with exactly these keys:
{
  "summary": "2-3 sentences a non-technical business owner would understand",
  "severity_explanation": "why this matters in everyday language",
  "impact": "what could happen to customers or the business",
  "root_cause": "simple cause in plain English",
  "remediation": "what to ask a developer or host to do, in plain steps",
  "code_example": "",
  "verification_steps": "how a non-technical person can confirm it is fixed"
}
"""


def finding_user_prompt(payload: dict) -> str:
    return (
        "Analyze this authorized website security finding.\n"
        f"Title: {payload.get('title')}\n"
        f"Severity: {payload.get('severity')}\n"
        f"Category: {payload.get('category')}\n"
        f"Description: {payload.get('description')}\n"
        f"Evidence: {payload.get('evidence')}\n"
        f"Impact: {payload.get('impact')}\n"
        f"Recommendation: {payload.get('recommendation')}\n"
        f"Affected component: {payload.get('affected_component')}\n"
        f"Known stack hint: {payload.get('stack_hint') or 'unknown'}\n"
        + JSON_INSTRUCTION
    )


def explain_simple_prompt(payload: dict) -> str:
    return (
        "Rewrite this authorized security finding for a non-technical website owner. "
        "Avoid jargon; if you must use a term, explain it in parentheses.\n"
        f"Title: {payload.get('title')}\n"
        f"Severity: {payload.get('severity')}\n"
        f"Category: {payload.get('category')}\n"
        f"Description: {payload.get('description')}\n"
        f"Impact: {payload.get('impact')}\n"
        f"Recommendation: {payload.get('recommendation')}\n"
        + SIMPLE_JSON_INSTRUCTION
    )


def third_party_explanation_prompt(payload: dict) -> str:
    return (
        "Explain inherited third-party website risk to a non-technical website owner. "
        "Only use the supplied authorized scan data. Do not claim a vendor is breached unless breach_flag is true. "
        "Explain that vendor risk is separate from the site's own security score.\n"
        f"PRIMARY SECURITY SCORE: {payload.get('primary_score')}\n"
        f"VENDOR RISK SCORE: {payload.get('vendor_risk_score')}\n"
        f"RISK LEVEL: {payload.get('risk_level')}\n"
        f"DETECTED SERVICES: {payload.get('detected_count')}\n"
        f"ASSESSED SERVICES: {payload.get('assessed_count')}\n"
        f"VENDOR DETAILS:\n{payload.get('domains')}\n"
        + SIMPLE_JSON_INSTRUCTION
    )


def coach_prompt(scan_summary: str, priority: dict) -> str:
    return (
        "Build a short guided coaching plan for the operator after an authorized scan. "
        "Focus on the single highest-priority open finding first.\n"
        f"SCAN SUMMARY:\n{scan_summary}\n\n"
        f"PRIORITY FINDING:\n"
        f"Title: {priority.get('title')}\n"
        f"Severity: {priority.get('severity')}\n"
        f"Description: {priority.get('description')}\n"
        f"Recommendation: {priority.get('recommendation')}\n\n"
        "Respond as JSON with keys summary, severity_explanation, impact, root_cause, remediation, code_example, verification_steps. "
        "Put a friendly intro in summary. Put numbered coach steps in remediation (1. 2. 3.)."
    )


def copilot_user_prompt(question: str, context: str) -> str:
    return (
        "Answer the operator using only the provided scan context for their own websites. "
        "If the context is insufficient, say so. Prioritize highest-severity open findings.\n\n"
        f"SCAN CONTEXT:\n{context}\n\n"
        f"QUESTION:\n{question}\n\n"
        "Respond as JSON with keys summary, severity_explanation, impact, root_cause, remediation, code_example, verification_steps. "
        "Put the chat answer in summary (and expand remediation if they asked how to fix something)."
    )
