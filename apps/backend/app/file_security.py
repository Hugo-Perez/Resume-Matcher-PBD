"""Owner-only filesystem permissions for the local data store."""

import os
from pathlib import Path


def set_private_umask() -> None:
    """Ensure newly created data files/directories exclude group and other."""
    if os.name != "nt":
        os.umask(0o077)


def secure_directory(path: Path, mode: int = 0o700) -> None:
    """Create or tighten a directory that holds personal data."""
    path.mkdir(parents=True, exist_ok=True)
    try:
        path.chmod(mode)
    except OSError:
        # Best effort: a read-only or foreign-owned directory must not crash startup.
        pass


def secure_sqlite_path(path: Path) -> None:
    """Tighten the SQLite database and its WAL/SHM sidecars to 0600."""
    secure_directory(path.parent)
    for suffix in ("", "-wal", "-shm"):
        target = path if not suffix else path.with_name(path.name + suffix)
        try:
            if target.exists():
                target.chmod(0o600)
        except OSError:
            pass
