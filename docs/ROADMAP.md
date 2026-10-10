# ImpactX roadmap

Each phase ends with: tests and CI green, threat model updated, ASVS checklist updated
with evidence, docs current, and a demo on synthetic data. Phases are sequenced by
dependency and risk, not by calendar. No phase handles real founder data until D6
(legal review) in [DECISIONS.md](DECISIONS.md) is resolved.

## Phase 1 — Secure foundation ✅ (this phase)

Architecture and ADRs · threat model · security policy · ASVS baseline checklist ·
Django 6.1 scaffold with fail-closed production config · strict CSP and security headers ·
custom user model · JSON logging with redaction · health probes · safe error states ·
design system and landing page · AI gateway interfaces (disabled) · tests · CI (lint,
types, PostgreSQL tests, pip-audit, deploy check).

## Phase 2 — Identity, access control and audit

- Approve ADR-011; integrate django-allauth: signup (behind a feature flag), email
  verification, login, logout, password reset and change, throttling, enumeration-safe
  responses.
- MFA (TOTP and WebAuthn), mandatory for staff, reviewer and admin roles; admin access
  requires MFA.
- Role and permission model: `Role`, `VentureMembership` (owner, member), staff roles
  (support, reviewer, programme manager, admin); central `can(user, action, obj)` service;
  ownership-scoped querysets.
- Append-only `audit` module recording sign-in events, permission changes, admin actions
  and data access to private resources.
- Account self-service: profile, data export (JSON), account deletion request flow with a
  grace period.
- Branded auth pages, onboarding flow and empty dashboard shells (founder, staff).
- Secret scanning in CI; authorisation test-matrix pattern.

## Phase 3 — Venture workspace and evidence

Ventures (track, stage, team) · problem statements · customer interview log ·
competitor analysis · validation experiments · milestones · private file storage
(object storage, signed URLs, type and content validation, malware-scan queue) · evidence
submissions linked to stage requirements · founder dashboard with progress timeline.

## Phase 4 — Review, verification and progression

Reviewer assignment (time-boxed and scoped) · review queues · structured rubrics per stage
and track · verification decisions with reasons · disputes and appeals · human-approved
stage progression · private founder reports · notifications (email and in-app) ·
staff workspace.

## Phase 5 — Community, journals and mentors

Consent-based public Founder Journals (granular, revocable, preview before publishing) ·
venture history pages · mentor and specialist profiles · matching and session booking ·
mentor notes (private to mentor and founder) · moderation tools.

## Phase 6 — AI capabilities (one at a time, each with evals)

Provider selection ADR (D9) · real budgets and usage dashboards · per-venture retrieval ·
**AI Founder Coach** → **Business Builder** → **Evidence Intelligence** (gap-spotting,
never verification) → **Mentor Copilot** → **Portfolio Intelligence** (aggregate,
staff-only). Each ships with an evaluation dataset, quality thresholds, red-team
prompt-injection tests and UI labelling of model output.

## Phase 7 — Programmes, partners and funding applications

Cohorts and intakes · corporate challenges · partner, sponsor and employer workspaces
(scoped data access) · applications for intensive support and funding · due-diligence
checklists · human review panels with conflict-of-interest declarations · decision
records. **No automated disbursement or investment decisions.** Payments require their
own threat model and ADR.

## Phase 8 — Grow, alumni and insight

Alumni support · long-term venture tracking (consented) · impact measurement for Social
track · programme reporting for sponsors (aggregated and anonymised) · analytics with
privacy controls.

## Cross-cutting, continuous

Accessibility audits (WCAG 2.2 AA) · performance budgets for low-end devices · dependency
updates · quarterly restore drills · penetration test before public launch · threat-model
reviews per phase · Django 6.2 LTS upgrade (by Q2 2027).
