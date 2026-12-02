"""Redact personal data from logs and summarize validation errors safely."""

import logging
import re

from pydantic import ValidationError

REDACTED = "[REDACTED]"
MAX_LOG_MESSAGE_CHARS = 2000

_EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@(?:[\w-]+\.)+[A-Za-z]{2,}(?![\w.-])")
_PHONE_RE = re.compile(r"(?<!\w)\+?\d[\d().\s-]{6,}\d(?!\w)")
_SECRET_RE = re.compile(r"(?i)\b(?:sk|pk|rk)[-_][A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+")
# LiteLLM DEBUG lines print messages/prompts directly, even with its message
# logging flag off. Redact the content value itself.
_CONTENT_FIELD_RE = re.compile(
    r"(?i)(['\"]?(?:content|prompt)['\"]?\s*:\s*)(['\"])(.*?)\2"
)


def redact_text(text: str) -> str:
    """Remove common PII/secrets and cap unexpectedly large log payloads."""
    redacted = _CONTENT_FIELD_RE.sub(
        lambda match: f"{match.group(1)}{match.group(2)}{REDACTED}{match.group(2)}",
        text,
    )
    redacted = _BEARER_RE.sub(f"Bearer {REDACTED}", redacted)
    redacted = _SECRET_RE.sub(REDACTED, redacted)
    redacted = _EMAIL_RE.sub(REDACTED, redacted)
    redacted = _PHONE_RE.sub(REDACTED, redacted)
    redacted = _URL_RE.sub(REDACTED, redacted)
    if len(redacted) > MAX_LOG_MESSAGE_CHARS:
        omitted = len(redacted) - MAX_LOG_MESSAGE_CHARS
        redacted = f"{redacted[:MAX_LOG_MESSAGE_CHARS]}...[redacted {omitted} chars]"
    return redacted


def safe_exception_summary(error: BaseException) -> str:
    """Error type and field names only; never Pydantic input values."""
    if isinstance(error, ValidationError):
        details = []
        for item in error.errors(include_input=False, include_url=False):
            location = ".".join(str(part) for part in item.get("loc", ())) or "<root>"
            message = str(item.get("msg", "invalid value"))
            details.append(f"{location}: {message}")
        return f"ValidationError ({'; '.join(details)})"
    return redact_text(f"{type(error).__name__}: {error}")


class RedactionFilter(logging.Filter):
    """Scrub PII/secrets from every record that reaches the configured loggers."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        record.msg = redact_text(message)
        record.args = ()
        return True


def install_log_redaction_filter() -> None:
    """Attach the filter to existing application/runtime loggers and handlers."""
    redaction = RedactionFilter()
    loggers = [logging.getLogger()]
    for candidate in logging.Logger.manager.loggerDict.values():
        if isinstance(candidate, logging.Logger):
            loggers.append(candidate)
    for logger in loggers:
        name = logger.name
        if name and not (
            name.startswith("app")
            or name.startswith("uvicorn")
            or name.startswith("LiteLLM")
        ):
            continue
        if not any(isinstance(item, RedactionFilter) for item in logger.filters):
            logger.addFilter(redaction)
        for handler in logger.handlers:
            if not any(isinstance(item, RedactionFilter) for item in handler.filters):
                handler.addFilter(redaction)
