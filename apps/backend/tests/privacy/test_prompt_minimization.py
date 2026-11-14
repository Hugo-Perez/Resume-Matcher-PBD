"""Privacy property: prompts must not include contact data they do not need.

The tailoring prompt explicitly tells the model not to output ``personalInfo``
and the application restores it locally afterwards. Sending it to the provider
is therefore unnecessary disclosure. The same applies to a short cover letter:
the contact block is rendered locally by the print page, not by the model.
"""

import json

import pytest

from app.llm import LLMConfig
from app.services import cover_letter, improver

CONTACT_MARKERS = {
    "email": "pii-prompt-marker@example.com",
    "phone": "+1-555-0199",
    "location": "PII Prompt Marker City",
    "linkedin": "linkedin.com/in/pii-prompt-marker",
    "github": "github.com/pii-prompt-marker",
}


@pytest.fixture
def resume_with_contact_markers() -> dict:
    return {
        "personalInfo": {
            "name": "PII Prompt Marker",
            "title": "Engineer",
            "email": CONTACT_MARKERS["email"],
            "phone": CONTACT_MARKERS["phone"],
            "location": CONTACT_MARKERS["location"],
            "website": "https://pii-prompt-marker.example",
            "linkedin": CONTACT_MARKERS["linkedin"],
            "github": CONTACT_MARKERS["github"],
        },
        "summary": "Engineer with experience building reliable services.",
        "workExperience": [
            {
                "id": 1,
                "title": "Engineer",
                "company": "Acme",
                "location": "Remote",
                "years": "2020 - Present",
                "description": ["Built and operated a Python service"],
            }
        ],
        "education": [],
        "personalProjects": [],
        "additional": {
            "technicalSkills": ["Python"],
            "languages": [],
            "certificationsTraining": [],
            "awards": [],
        },
        "customSections": {},
        "sectionMeta": [],
    }


def _leaked_fields(prompt: str) -> list[str]:
    return [name for name, value in CONTACT_MARKERS.items() if value in prompt]


@pytest.mark.privacy
@pytest.mark.service
async def test_tailoring_prompt_excludes_contact_details(
    monkeypatch: pytest.MonkeyPatch,
    resume_with_contact_markers: dict,
) -> None:
    captured: dict[str, str] = {}

    async def fake_complete_json(prompt: str, **kwargs: object) -> dict:
        captured["prompt"] = prompt
        return {"changes": [], "strategy_notes": ""}

    monkeypatch.setattr(improver, "complete_json", fake_complete_json)
    monkeypatch.setattr(
        improver,
        "get_llm_config",
        lambda: LLMConfig(
            provider="openai_compatible",
            model="privacy-probe",
            api_key="",
        ),
    )
    monkeypatch.setattr(improver, "get_safe_max_tokens", lambda *a, **k: 4096)

    await improver.generate_resume_diffs(
        original_resume=json.dumps(resume_with_contact_markers),
        job_description="We need a Python engineer at Acme.",
        job_keywords={
            "required_skills": ["Python"],
            "preferred_skills": [],
            "keywords": ["Python"],
        },
        original_resume_data=resume_with_contact_markers,
        prompt_id="keywords",
    )

    leaked = _leaked_fields(captured["prompt"])
    assert not leaked, (
        "The tailoring prompt sent unnecessary contact details to the model: "
        f"{', '.join(leaked)}. Strip personalInfo before building the prompt; "
        "it is restored locally after the model responds."
    )


@pytest.mark.privacy
@pytest.mark.service
async def test_cover_letter_prompt_excludes_contact_details(
    monkeypatch: pytest.MonkeyPatch,
    resume_with_contact_markers: dict,
) -> None:
    captured: dict[str, str] = {}

    async def fake_complete(prompt: str, **kwargs: object) -> str:
        captured["prompt"] = prompt
        return "Dear hiring manager,"

    monkeypatch.setattr(cover_letter, "complete", fake_complete)

    await cover_letter.generate_cover_letter(
        resume_with_contact_markers,
        "We need a Python engineer at Acme.",
    )

    leaked = _leaked_fields(captured["prompt"])
    assert not leaked, (
        "The cover-letter prompt sent unnecessary contact details to the model: "
        f"{', '.join(leaked)}. The contact block is rendered locally by the "
        "print page; the model only needs the qualifications."
    )
