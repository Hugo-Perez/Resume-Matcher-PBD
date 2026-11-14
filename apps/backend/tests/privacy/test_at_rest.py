"""Privacy property: resume data is protected at rest and after deletion.

SQLite is the default store. The database and its WAL/SHM sidecars contain the
full resume, job description and generated text. They must not be readable by
other local users, and deleting/resetting data must not leave recoverable
copies in free pages.
"""

import stat
from pathlib import Path

import pytest

from app.database import Database

MARKER = "PII-AT-REST-MARKER-6f1c"


def _files(directory: Path) -> list[Path]:
    return [path for path in directory.rglob("*") if path.is_file()]


@pytest.mark.privacy
@pytest.mark.sqlite_only
async def test_sqlite_files_are_owner_only(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "resume_matcher.db")
    await db.create_resume(content=f"SECRET {MARKER}", is_master=True)
    await db.close()

    exposed = []
    for path in _files(tmp_path):
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            exposed.append(f"{path.name} ({oct(mode)})")
    assert not exposed, (
        "Resume database files are readable by other local users: "
        f"{', '.join(exposed)}. Create the data directory with mode 0700 and "
        "the database/WAL/SHM files with mode 0600."
    )


@pytest.mark.privacy
@pytest.mark.sqlite_only
async def test_deleted_resume_is_not_recoverable(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "resume_matcher.db")
    resume = await db.create_resume(content=f"SECRET {MARKER}", is_master=True)
    await db.delete_resume(resume["resume_id"])
    await db.close()

    leaked = [path.name for path in _files(tmp_path) if MARKER.encode() in path.read_bytes()]
    assert not leaked, (
        "Deleted resume content is still present in the database file(s): "
        f"{', '.join(leaked)}. SQLite keeps deleted rows in free pages unless "
        "secure_delete/VACUUM is used."
    )


@pytest.mark.privacy
@pytest.mark.sqlite_only
async def test_reset_removes_resume_content(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "resume_matcher.db")
    await db.create_resume(content=f"SECRET {MARKER}", is_master=True)
    await db.reset_database()
    await db.close()

    leaked = [path.name for path in _files(tmp_path) if MARKER.encode() in path.read_bytes()]
    assert not leaked, (
        "The 'reset database' action left resume content in the database file(s): "
        f"{', '.join(leaked)}. Truncating tables does not remove the old pages; "
        "checkpoint the WAL and VACUUM (or use secure_delete) after reset."
    )
