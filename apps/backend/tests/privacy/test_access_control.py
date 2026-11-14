"""Privacy property: resume content requires authentication.

The app is designed for loopback-only use, but the documentation supports LAN
exposure for phones/other computers. In that mode the API has no access
control, so any device on the network can read every resume. This test fails
until an authentication/per-install token layer exists.
"""

import httpx
import pytest

from app.main import app


@pytest.mark.privacy
@pytest.mark.integration
async def test_resume_content_is_not_readable_without_authentication(
    isolated_backend_state,
) -> None:
    db = isolated_backend_state
    marker = "PII-ACCESS-MARKER-1e"
    resume = await db.create_resume(
        content=f"CONFIDENTIAL {marker}",
        is_master=True,
        processed_data={"personalInfo": {"name": marker}},
    )

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(
            "/api/v1/resumes", params={"resume_id": resume["resume_id"]}
        )

    assert response.status_code in (401, 403), (
        "Resume content is readable without authentication. The default "
        "loopback binding mitigates this, but the documented LAN mode does not. "
        "Require a per-install token (or a reverse proxy with authentication) "
        "for every data endpoint."
    )
