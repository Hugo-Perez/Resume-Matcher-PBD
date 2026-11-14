"""Privacy property: logs must not contain resume content.

Two paths are covered:
1. Pydantic validation errors include the invalid input value. Callers log the
   exception verbatim, so a malformed resume can put the user's text in logs.
2. LiteLLM's DEBUG logger prints the full request body, including the prompt.
"""

import contextlib
import logging
import re
from collections.abc import Iterator

import httpx
import pytest
import respx
from fastapi import HTTPException
from pydantic import ValidationError

from app.llm import LLMConfig, complete
from app.routers.resumes import _raise_improve_error
from app.schemas import ResumeData

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")


def _excerpt(record: logging.LogRecord, marker: str, width: int = 40) -> str:
    """The marker with ``width`` characters of context, without ANSI codes."""
    text = _ANSI_ESCAPE.sub("", record.getMessage())
    start = max(0, text.find(marker) - width)
    return repr(text[start : start + len(marker) + 2 * width])


class _MarkerHandler(logging.Handler):
    """Keep only the records whose message contains ``marker``."""

    def __init__(self, marker: str) -> None:
        super().__init__(level=logging.DEBUG)
        self.marker = marker
        self.hits: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        if self.marker in record.getMessage():
            self.hits.append(record)


@contextlib.contextmanager
def _capture_litellm_debug(marker: str) -> Iterator[_MarkerHandler]:
    """Capture LiteLLM DEBUG records without echoing them to the console.

    LiteLLM's own handler writes every DEBUG record to the console and the
    records propagate to pytest, so a failing assertion would otherwise dump
    the whole request. Muting both keeps the report to the records that leak
    the prompt.
    """
    logger = logging.getLogger("LiteLLM")
    handler = _MarkerHandler(marker)
    previous_level = logger.level
    previous_propagate = logger.propagate
    previous_handler_levels = [(h, h.level) for h in logger.handlers]
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    for existing in logger.handlers:
        existing.setLevel(logging.CRITICAL + 1)
    logger.addHandler(handler)
    try:
        yield handler
    finally:
        logger.removeHandler(handler)
        for existing, level in previous_handler_levels:
            existing.setLevel(level)
        logger.setLevel(previous_level)
        logger.propagate = previous_propagate


@pytest.fixture(autouse=True)
def _litellm_httpx(monkeypatch: pytest.MonkeyPatch) -> None:
    import litellm

    import app.llm as llm

    monkeypatch.setattr(litellm, "disable_aiohttp_transport", True, raising=False)
    monkeypatch.setattr(llm, "_router", None)
    monkeypatch.setattr(llm, "_router_config_key", "")
    try:
        litellm.in_memory_llm_clients_cache.flush_cache()
    except Exception:
        pass


@pytest.mark.privacy
@pytest.mark.unit
def test_validation_errors_do_not_log_resume_content(caplog) -> None:
    marker = "PII-LEAK"
    caplog.set_level(logging.ERROR)
    try:
        ResumeData.model_validate(
            {"personalInfo": {"name": {"email": f"{marker}@example.com"}}}
        )
    except ValidationError as error:
        with pytest.raises(HTTPException):
            _raise_improve_error("preview", "stage", error, "detail")

    assert marker not in caplog.text, (
        "A Pydantic validation error was logged with its input value, putting "
        "resume content in the logs. Log only the error type/field names, or "
        "use errors(include_input=False) and a redaction filter."
    )


@pytest.mark.privacy
@pytest.mark.integration
@respx.mock
async def test_debug_llm_logs_do_not_include_prompt() -> None:
    marker = "PII-LOG-PROMPT-MARKER-9a"
    respx.post("http://local-llm.test/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "chatcmpl-probe",
                "object": "chat.completion",
                "created": 1700000000,
                "model": "probe",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "ok"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 1,
                    "completion_tokens": 1,
                    "total_tokens": 2,
                },
            },
        )
    )
    config = LLMConfig(
        provider="openai_compatible",
        model="probe",
        api_key="",
        api_base="http://local-llm.test/v1",
    )

    with _capture_litellm_debug(marker) as captured:
        await complete(marker, config=config)

    leaked = [
        f"{record.filename}:{record.lineno} {_excerpt(record, marker)}"
        for record in captured.hits
    ]
    assert not leaked, (
        "LiteLLM DEBUG logging printed the full prompt, including resume "
        f"content, at {', '.join(leaked)}. Set "
        "litellm.turn_off_message_logging = True and/or add a redaction "
        "filter before enabling DEBUG in a shared environment."
    )
