import { afterEach, expect, it } from 'vitest';
import { readResumeWizardDraft } from '@/lib/utils/resume-wizard-storage';

afterEach(() => localStorage.clear());

/**
 * Privacy property: an abandoned resume-wizard draft contains the user's
 * name, contact details and employment history. It must not stay in browser
 * storage indefinitely. The builder and attachment drafts already expire
 * after 30 days; the wizard draft has no TTL.
 */
it('expires an abandoned resume-wizard draft after the 30-day draft window', () => {
  const old = Date.now() - 31 * 24 * 60 * 60 * 1000;
  localStorage.setItem(
    'resume_wizard_draft',
    JSON.stringify({
      schemaVersion: 1,
      state: {
        step: 'question',
        asked_count: 1,
        progress: { current: 1, total: 10 },
        resume_data: {
          personalInfo: {
            name: 'PII-WIZARD-MARKER',
            email: 'pii-wizard-marker@example.com',
          },
          workExperience: [],
          education: [],
          personalProjects: [],
          additional: {},
          customSections: {},
        },
        current_question: { text: 'Next?', section: 'summary' },
        history: [],
        inferred_skills: [],
        is_complete: false,
        warnings: [],
        updatedAt: old,
      },
    })
  );

  expect(readResumeWizardDraft()).toBeNull();
});
