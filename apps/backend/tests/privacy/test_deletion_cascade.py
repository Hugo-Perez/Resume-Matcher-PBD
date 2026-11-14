"""Privacy property: deleting a resume removes derived copies of its content.

A tailored resume has an ``improvements`` row that stores the applied changes
(including the new bullet text). Deleting the tailored resume must remove or
clear that derived copy, otherwise the user's "delete" is incomplete.
"""

import pytest
from sqlalchemy import select

from app.database import Database
from app.models import Improvement

MARKER = "PII-DELETION-MARKER-2d9a"


@pytest.mark.privacy
@pytest.mark.sqlite_only
async def test_deleting_a_tailored_resume_removes_its_improvement_copy(
    tmp_path,
) -> None:
    db = Database(db_path=tmp_path / "resume_matcher.db")
    master = await db.create_resume(content="MASTER", is_master=True)
    job = await db.create_job(content="JOB", resume_id=master["resume_id"])
    tailored = await db.create_tailored_resume(
        request_id="privacy-request",
        original_resume_id=master["resume_id"],
        job_id=job["job_id"],
        resume_fields={
            "content": f"TAILORED {MARKER}",
            "content_type": "json",
            "is_master": False,
            "parent_id": master["resume_id"],
            "processing_status": "ready",
        },
        improvements=[{"suggestion": f"IMPROVEMENT {MARKER}"}],
    )

    await db.delete_resume(tailored["resume_id"])

    async with db._session() as session:
        rows = (await session.execute(select(Improvement))).scalars().all()
    leaked = [row.request_id for row in rows if MARKER in str(row.__dict__)]
    await db.close()

    assert not leaked, (
        "Deleting a tailored resume left its content in the improvements table "
        f"(request_id(s): {', '.join(leaked)}). Cascade the delete or clear the "
        "derived improvement payload."
    )
