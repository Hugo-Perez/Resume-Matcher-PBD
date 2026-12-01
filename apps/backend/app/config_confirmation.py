"""One-time terminal confirmation for changes that redirect model traffic."""

from __future__ import annotations

import hashlib
import json
import secrets
import sys
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

CONFIRMATION_TTL_SECONDS = 300
MAX_ATTEMPTS = 5
MAX_PENDING = 10

_CODE_SPACE = 1_000_000


@dataclass
class _PendingConfirmation:
    fingerprint: str
    code_hash: str
    expires_at: float
    attempts: int = 0


class ConfirmationError(Exception):
    """A confirmation was missing, expired, mismatched, or guessed wrong."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


_pending: dict[str, _PendingConfirmation] = {}
_lock = threading.Lock()


def change_fingerprint(provider: str, api_base: str | None) -> str:
    """Bind a confirmation to one exact provider/endpoint pair."""
    return json.dumps(
        {"provider": provider, "api_base": normalize_endpoint(api_base)},
        separators=(",", ":"),
        sort_keys=True,
    )


def normalize_endpoint(api_base: str | None) -> str:
    """Compare-ready endpoint without a trailing slash."""
    return (api_base or "").strip().rstrip("/")


def _hash_code(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def _prune_expired(now: float) -> None:
    for confirmation_id, pending in list(_pending.items()):
        if pending.expires_at <= now:
            del _pending[confirmation_id]


def _display_endpoint(api_base: str | None) -> str:
    """Print the endpoint without credentials, query, or fragment."""
    if not api_base:
        return "provider default"
    try:
        parts = urlsplit(api_base)
    except ValueError:
        return "(invalid endpoint)"
    if not parts.scheme or parts.hostname is None:
        return api_base
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    netloc = f"{host}:{parts.port}" if parts.port is not None else host
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _print_terminal_message(message: str) -> None:
    """Write to the controlling terminal; fall back to stderr when headless."""
    try:
        with open("/dev/tty", "w", encoding="utf-8") as terminal:
            print(message, file=terminal, flush=True)
        return
    except OSError:
        pass
    print(message, file=sys.stderr, flush=True)


def create_confirmation(
    fingerprint: str,
    *,
    provider: str,
    api_base: str | None,
) -> tuple[str, int]:
    """Create a pending change, print its one-time code, return (id, TTL)."""
    now = time.monotonic()
    with _lock:
        _prune_expired(now)
        # A repeated save replaces the old code for the same exact change.
        for confirmation_id, pending in list(_pending.items()):
            if pending.fingerprint == fingerprint:
                del _pending[confirmation_id]
        while len(_pending) >= MAX_PENDING:
            _pending.pop(next(iter(_pending)))

        confirmation_id = secrets.token_urlsafe(24)
        code = f"{secrets.randbelow(_CODE_SPACE):06d}"
        _pending[confirmation_id] = _PendingConfirmation(
            fingerprint=fingerprint,
            code_hash=_hash_code(code),
            expires_at=now + CONFIRMATION_TTL_SECONDS,
        )

    minutes = CONFIRMATION_TTL_SECONDS // 60
    _print_terminal_message(
        "\n"
        "============================================================\n"
        "Resume Matcher: AI endpoint change confirmation\n"
        f"Provider: {provider}\n"
        f"Endpoint: {_display_endpoint(api_base)}\n"
        f"Confirmation code: {code}\n"
        f"Expires in {minutes} minutes. Enter it in Settings to allow\n"
        "the change. If you did not request this, ignore the code.\n"
        "============================================================\n"
    )
    return confirmation_id, CONFIRMATION_TTL_SECONDS


def confirm_change(confirmation_id: str, code: str, fingerprint: str) -> None:
    """Consume a pending confirmation after checking code and exact change."""
    now = time.monotonic()
    with _lock:
        _prune_expired(now)
        pending = _pending.get(confirmation_id)
        if pending is None:
            raise ConfirmationError(
                "confirmation_expired",
                "This confirmation expired or was already used. Save again to get a new code.",
            )
        if not secrets.compare_digest(pending.fingerprint, fingerprint):
            raise ConfirmationError(
                "confirmation_mismatch",
                "This confirmation is for a different endpoint change. Save again.",
            )

        pending.attempts += 1
        if not secrets.compare_digest(pending.code_hash, _hash_code(code.strip())):
            if pending.attempts >= MAX_ATTEMPTS:
                del _pending[confirmation_id]
                raise ConfirmationError(
                    "confirmation_locked",
                    "Too many incorrect attempts. Save again to get a new code.",
                )
            raise ConfirmationError(
                "invalid_confirmation_code",
                "Invalid confirmation code.",
            )

        del _pending[confirmation_id]
