# Architecture decision records

Format: context → decision → consequences. Status: Accepted · Proposed (needs owner
approval) · Superseded.

---

## ADR-001 Modular monolith — Accepted (2026-10-10)

**Context.** One small team; tightly related domains (ventures, evidence, reviews, funding)
that need consistent transactions and authorisation; low operating budget.
**Decision.** A single Django project with domain apps under `apps/`, communicating
through service and selector functions. No microservices.
**Consequences.** Simple deploys, one database, one authorisation model. Boundaries need
discipline (CLAUDE.md rules, code review). The first extraction candidate is a
background-job worker (AI, file scanning, email), deployed from the same codebase.

## ADR-002 Python 3.12 + Django 6.1 — Accepted

**Context.** AI work is Python-native. Django provides mature auth, ORM, migrations,
admin, CSRF, and (since 6.0) a native CSP middleware.
**Decision.** Django 6.1.x on Python 3.12 (the installed interpreter; supported until 2028).
**Consequences.** We must move to Django 6.2 LTS (expected April 2027) before 6.1 support
ends. We adopted 6.1's `MAILERS` email API rather than the deprecated `EMAIL_*` settings.
`django-stubs-ext` is a runtime dependency so generic admin and form classes work.

## ADR-003 Server-rendered UI with a hand-built design system — Accepted

**Context.** We need a premium, accessible UI that is fast on low-end Android phones, with
a strict CSP. No Node toolchain is available in the current environment.
**Decision.** Django templates; one token-based CSS design system
(`static/css/design-system.css`) plus page stylesheets; inline SVG icons from a fixed
allowlist; zero JavaScript in Phase 1 (the mobile menu uses `<details>`). Future
interactivity uses small self-hosted modules (e.g. htmx) loaded from `'self'`.
**Consequences.** No Tailwind or React build. Design consistency depends on using tokens.
An SPA can still be added later for specific workspaces if evidence justifies it.

## ADR-004 PostgreSQL everywhere it matters; SQLite locally — Accepted

**Decision.** Production, staging and CI use PostgreSQL (production settings reject
anything else; TLS `sslmode=require` by default). Local development and local test runs
use SQLite for zero-setup onboarding.
**Consequences.** CI is the source of truth for database behaviour.

## ADR-005 uv, lockfile and release cooldown — Accepted

**Decision.** uv manages dependencies; `uv.lock` is committed; `exclude-newer` refuses
packages published in the 14 days before the cutoff date. **Exception:** Django
point releases are allowed through `exclude-newer-package`, because Django ships security
fixes in early-month point releases (6.1.2 was published 2026-10-06). The cutoff date is
bumped deliberately, in its own commit, when upgrading.
**Consequences.** New releases arrive at least two weeks late, apart from Django security
releases. pip-audit runs against a hashed export in CI.

## ADR-006 Custom user model — Accepted

**Decision.** `accounts.User` uses email as the login identifier (stored lowercase, with
case-insensitive uniqueness enforced by the database), a single `full_name` plus an
optional `preferred_name` (no first/last-name assumption), and a UUID `public_id`. Integer
PKs are never exposed.
**Consequences.** Created before the first migration, as Django requires. Roles and venture
memberships are separate models (Phase 2), never boolean flags editable by users.

## ADR-007 Strict CSP via Django's native middleware; no third-party origins — Accepted

**Decision.** `default-src 'none'`; scripts, styles, fonts and images from `'self'` only
(plus `data:` images); nonces available; `frame-ancestors`, `object-src` and `base-uri`
set to `'none'`. Fonts (Inter, Source Serif 4, OFL) are self-hosted.
**Consequences.** No Google Fonts, CDNs or third-party analytics without an ADR.
Templates must not contain inline script, style or handlers; this is enforced by
`tests/test_public.py`.

## ADR-008 HSTS preload deferred — Accepted

**Decision.** Production sends HSTS for 1 year with `includeSubDomains`. Preload is off
by default (`DJANGO_HSTS_PRELOAD`), because the preload list is hard to leave and the
domain is not final. Django's `security.W021` check is silenced only while preload is
disabled.
**Consequences.** Revisit once the production domain and every subdomain are HTTPS-only.

## ADR-009 AI gateway, disabled by default — Accepted

**Decision.** All model access goes through `apps.ai.gateway.AIGateway`, using a
server-built `AIScope`. The default provider is disabled and the default budget refuses.
Consequential tools cannot be registered. Every result is marked model-generated and
unverified.
**Consequences.** Enabling any external provider requires a new ADR covering the
provider's data retention, training use, processing region, sub-processors, DPA, the cost
budget, and which data classes may be sent. The deploy check warns whenever
`AI_PROVIDER != disabled`.

## ADR-010 Structured logging with redaction — Accepted

**Decision.** JSON logs to stdout with request IDs and a redaction filter for secret-like
keys and inline `key=value` secrets. SQL logging is capped at WARNING.
**Consequences.** Redaction is a safety net; code must still avoid logging sensitive data.

## ADR-011 Authentication library for Phase 2 — **Proposed (needs approval)**

**Context.** Phase 2 needs signup, email verification, login throttling, password reset,
MFA (TOTP and WebAuthn) and, later, social or SSO login.
**Proposal.** `django-allauth` (actively maintained, 65.x as of 2026-10) with its MFA
module, rather than writing custom flows.
**Alternatives.** Django's built-in auth views plus `django-otp` (more glue code, which is
more custom security code); a hosted identity provider (adds cost and a data processor,
and less control over the founder experience).

---

## Open decisions (owner input required)

| # | Decision | Why it matters | Placeholder now |
|---|---|---|---|
| D1 | Approve ADR-011 (django-allauth) | Blocks Phase 2 | — |
| D2 | Hosting platform and region | Latency, cost, data residency, backup features | None; not deployed |
| D3 | Production domain | HSTS, cookies, security.txt, email sender | `example.test` in tests |
| D4 | Transactional email provider | Verification and reset emails | SMTP placeholders |
| D5 | Security contact address | Vulnerability reporting | Pending in SECURITY.md |
| D6 | Legal review: NDPA 2023 obligations (DPO, registration, lawful basis), consent for any under-18 participants, privacy notice, terms | Must precede any real data collection | Landing page states no data is collected |
| D7 | Eligibility criteria and the relationship with BYU-Pathway (naming, any endorsement) | Public copy must not imply endorsement | Copy says "starting with BYU-Pathway students in Nigeria" only |
| D8 | Funding programme terms (source of funds, regulation, who decides) | Fund stage copy and workflows | Copy states funding is not currently offered |
| D9 | AI provider and data-processing terms | Phase 6 | Disabled |
| D10 | Committing the initial scaffold to Git and adding a remote | Project hygiene | Repo initialised, nothing committed |
