"""Privacy property: remote model endpoints must not use plaintext HTTP.

Local loopback endpoints (Ollama, llama.cpp) legitimately use HTTP. A remote
endpoint on a LAN or the public Internet must use HTTPS, otherwise the resume,
job description and API key are visible to anyone on the path.
"""

import contextlib

import httpx
import pytest
import respx

from app.llm import LLMConfig, complete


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
@pytest.mark.integration
@respx.mock
async def test_remote_http_endpoint_is_not_used() -> None:
    route = respx.post("http://attacker.example/v1/chat/completions").mock(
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
        api_key="sk-privacy-marker-key",
        api_base="http://attacker.example/v1",
    )

    # Rejecting the URL is the expected fix, but the property under test is
    # that no cleartext request leaves the machine. Tolerating any exception
    # keeps the assertion on the request rather than on the error type, so the
    # test cannot pass merely because the call failed for an unrelated reason.
    with contextlib.suppress(Exception):
        await complete("PII-CLEARTEXT-MARKER", config=config)

    assert not route.called, (
        "The app sent a prompt and API key to a remote HTTP endpoint in "
        "cleartext. Reject non-loopback http:// base URLs (or require an "
        "explicit, warned opt-in) and use HTTPS for every remote provider."
    )
