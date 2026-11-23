"""Redact personal details from resume data before it is sent to a model.

The full resume stays local. Only the fields the requested feature actually
needs are serialised into the prompt; the application restores identity fields
from the stored record after the model responds.
"""

import json
from copy import deepcopy
from typing import Any

_CONTACT_FIELDS = ("email", "phone", "location", "website", "linkedin", "github")
_REDACTED = "[redacted]"


def redact_resume_for_prompt(
    resume_data: dict[str, Any],
    *,
    keep_name: bool = False,
) -> dict[str, Any]:
    """Return a copy of ``resume_data`` with personalInfo redacted.

    Args:
        resume_data: Structured resume data (ResumeData format).
        keep_name: Retain ``personalInfo.name`` for features that address the
            candidate directly (cover letter, outreach message). No other
            personal field is retained.
    """
    redacted = deepcopy(resume_data)
    personal = redacted.get("personalInfo")
    if not isinstance(personal, dict):
        return redacted

    name = personal.get("name") if keep_name else None
    redacted.pop("personalInfo")
    if isinstance(name, str) and name.strip():
        redacted["personalInfo"] = {"name": name}
    return redacted


def redact_resume_text_for_prompt(
    resume_input: str,
    resume_data: dict[str, Any],
) -> str:
    """Redact a serialised resume, including the raw-markdown fallback.

    Tailoring prefers structured JSON, but falls back to the original text when
    the structured dates lack months. That text can also contain contact
    details, so parse it when it is JSON and otherwise redact the known contact
    values.
    """
    try:
        parsed = json.loads(resume_input)
    except (TypeError, json.JSONDecodeError):
        parsed = None
    if isinstance(parsed, dict):
        return json.dumps(redact_resume_for_prompt(resume_data), ensure_ascii=False)
    return _redact_contact_values(resume_input, resume_data)


def _redact_contact_values(text: str, resume_data: dict[str, Any]) -> str:
    personal = resume_data.get("personalInfo")
    if not isinstance(personal, dict):
        return text
    for field in _CONTACT_FIELDS:
        value = personal.get(field)
        if isinstance(value, str) and len(value) >= 4:
            text = text.replace(value, _REDACTED)
    return text
