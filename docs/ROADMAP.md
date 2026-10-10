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

## Phase 2 — Identity, access control and audit ✅ (2026-10-10)

Done: django-allauth (sign-up behind a flag, off by default; mandatory verification;
login and logout; single-use reset links; password change; enumeration-safe responses;
safe redirects) · layered Redis rate limits that fail closed · six code-defined roles,
`has_perm` and `can()`, object policies, 404-on-deny, audited privilege services, staff
console, administrator-only Django admin, `bootstrap_administrator` · append-only audit
trail with a PostgreSQL trigger · branded auth, account and staff pages · ASVS 5.0.0
mapping with exact IDs.

Carried forward: MFA (ADR-016), `VentureMembership` (with ventures), data export and
account deletion, secret scanning in CI, idle timeout (D12), session list, breached
passwords (D11).

## Phase 2b — Privileged-account hardening (next)

- **MFA** with allauth's `mfa` module: TOTP and recovery codes, WebAuthn as an option.
  Mandatory for Administrator and Staff (and Reviewer once it exists), enforced at login
  and before privileged actions.
- Self-service session list and sign-out of other sessions (ASVS 7.5.2); an admin
  action to end a user's sessions without suspending them (7.4.5).
- Idle timeout per D12.
- Secret scanning in CI; first run of CI on PostgreSQL once a remote exists.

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
