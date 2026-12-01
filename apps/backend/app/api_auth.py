"""Per-install bearer-token authentication for the local API.

The token is generated on first startup and stored owner-only in the data
directory. The Next.js proxy reads the same file and adds the header for every
browser request, so the browser never handles the token directly.
"""

import logging
import os
import secrets
from pathlib import Path

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.config import settings

logger = logging.getLogger(__name__)

TOKEN_FILE_NAME = ".api_token"
TOKEN_BYTES = 32
# Liveness is used by Docker and the startup script before the frontend exists.
_PUBLIC_PATHS = frozenset({"/api/v1/health", "/api/v1/health/"})
_UNPROTECTED_METHODS = frozenset({"OPTIONS"})


def api_token_path() -> Path:
    """Return the configured token file, or the per-install default."""
    configured = settings.api_token_file.strip()
    if configured:
        return Path(configured).expanduser()
    return settings.data_dir / TOKEN_FILE_NAME


def _restrict_permissions(path: Path) -> None:
    """Keep an existing token file owner-only even if its mode drifted."""
    if os.name == "nt":
        return
    try:
        if path.stat().st_mode & 0o777 != 0o600:
            path.chmod(0o600)
    except OSError:
        logger.warning("Could not restrict permissions on %s", path, exc_info=True)


def _read_token_file(path: Path) -> str | None:
    try:
        token = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return None
    except OSError:
        logger.warning("Could not read the API token file at %s", path, exc_info=True)
        return None
    if not token:
        return None
    _restrict_permissions(path)
    return token


def _write_token_file(path: Path, token: str) -> str:
    """Create the token file atomically with mode 0600 (or return the winner)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    except FileExistsError:
        existing = _read_token_file(path)
        if existing:
            return existing
        # A previous crash left an empty file: replace it.
        path.unlink(missing_ok=True)
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            descriptor = -1
            handle.write(f"{token}\n")
            handle.flush()
            os.fsync(handle.fileno())
        if os.name != "nt":
            path.chmod(0o600)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    return token


def get_api_token() -> str:
    """Return the configured token, creating and persisting one if needed."""
    configured = settings.api_token.strip()
    if configured:
        return configured

    path = api_token_path()
    existing = _read_token_file(path)
    if existing:
        return existing
    return _write_token_file(path, secrets.token_urlsafe(TOKEN_BYTES))


def _bearer_token(headers: Headers) -> str | None:
    scheme, _, value = headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        return None
    return value.strip() or None


class ApiTokenMiddleware:
    """Require ``Authorization: Bearer <token>`` on every ``/api/v1`` route."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if not (path == "/api/v1" or path.startswith("/api/v1/")):
            await self.app(scope, receive, send)
            return
        if path in _PUBLIC_PATHS or scope.get("method") in _UNPROTECTED_METHODS:
            await self.app(scope, receive, send)
            return

        try:
            expected = get_api_token()
        except OSError:
            logger.exception("Could not create or read the API token")
            await JSONResponse(
                {"detail": "API authentication is unavailable."},
                status_code=503,
            )(scope, receive, send)
            return

        provided = _bearer_token(Headers(scope=scope))
        if provided is not None and secrets.compare_digest(
            provided.encode("utf-8"), expected.encode("utf-8")
        ):
            await self.app(scope, receive, send)
            return

        logger.warning("Rejected unauthenticated request to %s", path)
        await JSONResponse(
            {"detail": "Unauthorized"},
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
        )(scope, receive, send)
