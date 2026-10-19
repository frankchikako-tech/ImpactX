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

## Phase 2b — Privileged-account hardening ✅ (2026-10-11)

Done: mandatory TOTP for Staff and Administrator (enforced in the permission layer),
hashed single-use recovery codes, step-up for sensitive actions, administrator and CLI
MFA resets, session list with per-session and "all others" sign-out, administrator
session revocation, server-side idle timeout (30/15 min) plus absolute lifetime,
breached-password validator (built, **off** until D11), suspicious-login detection and
throttled notifications (emails off until D4).

Carried forward: secret scanning in CI; first CI run on PostgreSQL plus a
cross-connection recovery-code concurrency test (OPERATIONS §12); TOTP secret encryption
(D14); WebAuthn/passkeys (phishing-resistant MFA); MFA for reviewers with Phase 4 (D16).

## Phase 2c — Verification and hardening closure (2026-10-16, uncommitted)

Built: TOTP secret encryption with rotation (ADR-022); fail-closed production email or
explicit disabled mode (ADR-023); proxy-consistency deploy checks (ADR-024); the
`purge_sessions` command; PostgreSQL-only concurrency tests for recovery codes.
**Not yet verified:** the PostgreSQL tests (they need a CI run); the purge schedule (D17).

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
