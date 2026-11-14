# Privacy-property tests

These tests encode the privacy issues identified in the PIA (Part 2). They are
expected to **fail** until the corresponding recommendation is implemented.
Each failure message names the privacy property that is currently violated.

Run only this suite:

```bash
cd apps/backend
uv run --extra dev pytest -m privacy -v
```

The tests use the same isolated temporary data directory as the rest of the
backend suite, so they never touch `apps/backend/data/`.

| File | Privacy property | Related finding | Who can exploit it |
| --- | --- | --- | --- |
| `test_prompt_minimization.py` | AI prompts must not contain contact details that the feature does not need. | Full resume JSON (name, email, phone, location, links) is sent to the model for tailoring and cover-letter generation. | Cloud provider/intermediary |
| `test_at_rest.py` | Resume data must not be readable by other local users and must not survive deletion/reset in the database file. | SQLite files are mode 0644; deleted rows remain in free pages; `reset_database` does not vacuum. | Local user/process; backup/thief; LAN user via F8 |
| `test_deletion_cascade.py` | Deleting a tailored resume must remove derived copies of its content. | `improvements` rows keep the tailored text after the resume is deleted. | Local user/process; backup/thief; LAN user via F8 |
| `test_endpoint_integrity.py` | An unauthenticated caller must not be able to redirect the model endpoint or exfiltrate a resume. | `PUT /config/llm-api-key` accepts a new `api_base` without authentication; `openai_compatible` needs no key, so the next generation sends the resume there. | Local process/user; LAN user (LAN mode) |
| `test_cleartext_transport.py` | Remote model endpoints must not use plaintext HTTP. | `openai_compatible`/`ollama` accept `http://` base URLs; the prompt and `Authorization` header travel in cleartext. | Network observer on the path |
| `test_log_hygiene.py` | Logs must not contain resume content. | Pydantic validation errors are logged with input values; LiteLLM `DEBUG` logs the full prompt. | Local log reader; backup/CI artifact reader |
| `test_access_control.py` | Resume content must not be readable without authentication. | The API has no authentication; the default loopback binding is the only mitigation. | Local process/user; LAN user (LAN mode) |
