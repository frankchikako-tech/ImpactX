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

## ADR-011 django-allauth for authentication — Accepted (approved 2026-10-10)

**Context.** Phase 2 needs sign-up, email verification, login throttling, password reset
and change, and enumeration resistance, with MFA to follow.
**Decision.** `django-allauth` 65.19.7, `account` app only (no social login, no phone,
no headless API). We verified its rate limiter, client-IP handling, timing equalisation
and enumeration behaviour by reading its source before configuring it. It is configured
through `ACCOUNT_*` settings and a project adapter (`apps/accounts/adapter.py`), and the
UI is restyled through its supported element and layout templates.
**Consequences.** We inherit allauth's security fixes, so it is covered by the release
cooldown exception (ADR-005 amendment). Two upstream behaviours shaped our
configuration. (1) Rate-limit counters are keyed by action and source, not by rate, so
two rates with the same source double-count; we configure at most one rate per source
(enforced by `tests/test_settings.py`). (2) The `login_failed` limit is enforced as a
form error (HTTP 200), not HTTP 429. `email_change.html` is overridden because upstream
uses an inline style that our CSP blocks.

## ADR-005 amendment — allauth security releases (2026-10-10)

django-allauth is added to `exclude-newer-package` alongside Django, because it is the
other package guarding authentication. 65.19.5–65.19.7 (published 2026-09-28 to
2026-10-01) are security releases; 65.19.5 fixes an open redirect in the core `account`
module. Each pinned date names the newest release whose changelog was reviewed.

## ADR-012 Registration behind a feature flag, off by default — Accepted

**Decision.** `IMPACTX_SIGNUP_ENABLED` (default `false`) controls self-registration
through the adapter's `is_open_for_signup`. While it is closed the sign-up page explains
this and no form is shown; POST attempts are refused and audited. Self-registered users
get only the Founder role.
**Consequences.** Turning registration on for real people still requires D4 (email
provider), D6 (legal review) and MFA for privileged roles (ADR-016).

## ADR-013 Code-defined roles and permissions; deny by default — Accepted

**Context.** Django's groups and permissions are editable at runtime through the admin,
which makes the effective privileges hard to review and easy to widen by accident.
**Decision.** Six roles (`apps/access/roles.py`) map to a fixed permission table in code.
`RoleAssignment` rows record grants with grantor, reason and revocation history. Two
checks always apply: `has_perm` (global, from roles) and `can(user, action, obj)` (per
object, via registered policies). Unknown permissions, unknown object types, inactive
and unverified accounts are all denied. Only `apps.access.services` changes roles or
account status; it forbids self-modification and removing the last administrator, and
audits denials. Django's `is_staff` is derived from the Administrator role;
`is_superuser` is never granted, and `createsuperuser` is disabled in favour of the
audited `bootstrap_administrator` command.
**Consequences.** Changing what a role can do requires a code change and review.
Founder, mentor, partner and reviewer roles carry no global powers yet; their object
permissions arrive with ventures (Phase 3) and assignments (Phase 4).

## ADR-014 Application-level append-only audit trail — Accepted

**Decision.** `AuditEvent` rows store event type, outcome, actor and target UUID
snapshots (no foreign keys), request ID, client IP and small redacted metadata. Failed
logins store a keyed HMAC of the attempted identifier, never the raw value. Rows are
append-only at the model and queryset level, and on PostgreSQL also via triggers that
reject UPDATE, DELETE and TRUNCATE. Every event is mirrored to the JSON log stream.
**Limitations (explicit).** This is tamper-*resistant*, not tamper-proof. A database
owner or superuser can drop the trigger and edit rows. Tamper-evidence requires shipping
logs to separate write-once storage (operations work at deployment). The trigger also
means Django `TransactionTestCase` and `flush` cannot be used against PostgreSQL.

## ADR-015 Rate limiting on a shared Redis store; fail closed — Accepted

**Decision.** allauth's built-in limiter, configured with one per-IP and one per-account
rate per action (`ACCOUNT_RATE_LIMITS`), on the default cache. Production requires
`REDIS_URL` with TLS (`rediss://`) unless `REDIS_ALLOW_PLAINTEXT=true` is set for a
private-network Redis, with 2-second socket timeouts. Django's Redis backend raises on
connection errors, so a protected request cannot continue without its check;
`SharedStoreUnavailableMiddleware` turns that into an audited 503. Locally an in-memory
cache is used (per process; acceptable only for development and tests).
**Consequences.** A Redis outage makes login, sign-up and password reset unavailable.
This is a deliberate availability-for-security trade-off; see OPERATIONS.md §7.
Per-account limits are short-windowed (8 per 15 minutes) and cleared by a successful
password reset, which limits deliberate lockout of a victim.

## ADR-016 MFA deferred to the next phase — **Superseded by ADR-018 (Phase 2b)**

**Context.** ASVS 6.3.3 (L2) requires MFA. allauth's MFA module needs extra dependencies
(`qrcode`; `fido2` for WebAuthn) and UX work, and was outside the Phase 2 brief.
**Decision.** Ship Phase 2 without MFA, keep registration closed, and make MFA for
Administrator and Staff roles the first task of the next phase, before any privileged
account is created in a shared environment.
**Risk.** Until then, privileged accounts are protected by a password, rate limiting,
mandatory verification, reauthentication for sensitive actions and audit, but not by a
second factor.

## ADR-017 Password policy aligned to ASVS 5.0.0 — Accepted

**Decision.** Minimum 12 characters, no maximum below 64 (Django imposes none), no
composition rules (Django's `NumericPasswordValidator` removed, per V6.2.5), a
common-password list (about 20,000 entries) and a documented context-word list
(`apps/accounts/validators.py`), with no forced rotation.
**Deviation.** ASVS strongly recommends 15 characters; we chose 12 to balance mobile
entry, and will revisit with MFA. Breached-password checking (V6.2.12): see ADR-020.

## ADR-018 Mandatory MFA for privileged roles; ImpactX recovery codes — Accepted (Phase 2b)

**Context.** Staff and administrators need a second factor (ASVS 6.3.3). We read
allauth 65.19.7's `mfa` source before deciding, and found:
(1) its recovery codes are re-derived from a seed stored in the database (no-op
`encrypt()` by default), can be viewed again after issue, and are 8 digits (about 26 bits);
(2) its reauthentication check accepts the *latest* authentication of any kind, so a
password re-entry satisfies it for an MFA user;
(3) `Authenticator.wrap()` imports WebAuthn, and therefore `fido2`, on every code check.
**Decision.**
- TOTP through allauth (`MFA_SUPPORTED_TYPES=["totp"]`, tolerance 0, used codes
  blocked for their 30-second step via the shared cache; no "trust this browser").
- **Recovery codes are ImpactX's own** (`apps/accounts/mfa.py`): 10 codes of 120 bits
  (24 Crockford base32 characters), stored only as SHA-256 digests (V6.5.2 permits a fast
  hash at ≥ 112 bits), shown once with `Cache-Control: no-store`, and consumed by
  an atomic conditional `UPDATE … WHERE used_at IS NULL`, so concurrent replay fails.
  They plug into allauth's login and reauthentication through the supported `MFA_FORMS`
  hook, share allauth's MFA rate limit, and record an `mfa` authentication with
  `type=recovery_code` through `allauth.account.internal.flows.login.record_authentication`.
  That is an *internal* allauth API, pinned by tests (`tests/test_mfa.py`); re-check it on
  every allauth upgrade.
- **Enforcement lives in the policy layer.** Privileged roles' permissions are granted only
  when the account has a TOTP authenticator **and** the current session's allauth
  authentication records include `mfa` (`PrivilegedSessionMiddleware` sets the flag). Every
  route, service call and the Django admin therefore inherits the rule; there is no
  per-view opt-in to forget. Denials redirect to Security and are audited
  (`access.privilege_withheld`).
- **Step-up:** privileged console actions, recovery-code generation, session revocation
  and (for MFA users) email change, password change and TOTP removal need an `mfa`
  record younger than `MFA_STEP_UP_MAX_AGE` (5 minutes). Password re-entry cannot satisfy
  it; the MFA confirm page no longer offers password as an alternative.
- Holders of privileged roles cannot remove their authenticator (`MFAAdapter`).
- **Recovery without self-escalation:** (a) a recovery code; (b) an administrator console
  reset (`mfa.reset`, never on oneself, with a recorded reason describing the identity
  check), which removes the authenticator and codes, ends the target's sessions and
  **grants nothing**; (c) for the last administrator, the `reset_mfa` management command
  (shell access, reason, confirmation, audited). After any reset the person re-enrols
  themselves.
- `django-allauth[mfa]` adds `qrcode` 8.2 and `fido2` 2.2.1 (with `cryptography` 50.0.1),
  because of point (3). WebAuthn stays disabled.
**Migration.** No account is silently enrolled. Existing privileged accounts keep their
roles but lose staff tools until their holder enrols TOTP (self-service, available to
any verified user) and completes a code in that session. This is not a lockout: sign-in,
enrolment and recovery remain available. See OPERATIONS.md §9.
**Consequences.** TOTP secrets are stored unencrypted, which is allauth's default (D14).

## ADR-019 Session inventory, revocation and idle timeout — Accepted (Phase 2b)

**Decision.** allauth's `usersessions` model records sessions at sign-in
(`USERSESSIONS_TRACK_ACTIVITY=False`, so there is no write per request). ImpactX's own
page at `/account/sessions/` (shadowing allauth's, which can only end *all* other
sessions and has no step-up) lists sessions with an opaque HMAC handle (never the
session key) and coarse device labels. It ends one session or all others; both require
fresh authentication. "End all" also deletes sessions that predate tracking, found by
scanning the database session table, so the claim "all sessions" is enforceable for
the DB session backend we use. Administrators can end a user's sessions without
suspending them (`sessions.revoke`).
**Idle timeout** (server-side middleware): 30 min by default and 15 min for privileged
roles (NIST SP 800-63B AAL2 guidance), configurable; production refuses 0 or a
privileged value above the general one. The last-activity time is written at most once a
minute. Because activity renews the database expiry, the same middleware enforces the
**absolute** 12-hour lifetime from sign-in. A request after expiry performs no action and
goes to sign-in (GET keeps `next`).
**Revocation policy.** Password change: other sessions end (session auth hash). Password
reset: all sessions end (hash changes). Suspension: sessions deleted, and the account is
refused anyway. Administrator MFA reset or session revocation: all target sessions
deleted. User "sign out others": all except the current one.
**Trade-off.** Long form entry beyond the idle window loses the unsubmitted form.

## ADR-020 Breached-password validator, off by default — Accepted (Phase 2b)

**Decision.** `BreachedPasswordValidator` in `AUTH_PASSWORD_VALIDATORS` (so sign-up,
change, reset and `bootstrap_administrator` apply it identically), with backends `off`
(default) and `hibp`. HIBP Pwned Passwords range API: only the first 5 hex characters of
the SHA-1 leave the server, `Add-Padding` hides the result size, 2-second timeout, and a
global cap on outbound lookups (60 per minute, configurable). **Fail open:** if the service
is unavailable, slow or capped, the check is skipped and audited; length, common-word and
context checks still apply. Nothing about the password is logged.
**Why off by default.** It sends requests to a third party (Cloudflare-hosted HIBP),
which the Phase 2b brief forbids introducing, and which is decision D11. **Privacy:** the
prefix reveals almost nothing on its own (each prefix matches hundreds of hashes); the
service still sees the server's IP and the timing of password changes.
**Alternative (not built).** A locally hosted corpus of breached SHA-1 hashes (several GB,
regular refresh) avoids the third party at the cost of storage and maintenance.

## ADR-021 Suspicious-login detection and security notifications — Accepted (Phase 2b)

**Decision.** Detection reads only our audit trail: a sign-in from a network (IPv4 /24,
IPv6 /48) unseen for this account in 90 days, when prior history exists; 5 failed sign-ins
against one identifier in 15 minutes; 3 second-factor failures in 15 minutes. Each fires
**once per threshold crossing**, never per attempt. These are prompts for the account
holder and administrators, never automatic access decisions; an IP network is not a
person or a place. Client IPs follow `ALLAUTH_TRUSTED_PROXY_COUNT`.
**Notifications** go only to the verified primary address, only when
`IMPACTX_SECURITY_NOTIFICATIONS_ENABLED=true` (an approved provider exists, D4), at most
once per kind per window (1 h for new networks and MFA failures, 6 h for failed sign-ins;
recovery-code use and MFA reset always). Messages contain no IP addresses, codes, keys or
secrets. Sent, skipped and failed outcomes are all audited. Production default: off.

## ADR-022 Authenticator secrets encrypted at rest — Accepted (Phase 2c)

**Context.** allauth stores TOTP secrets through `MFAAdapter.encrypt`/`decrypt`. We
verified in the installed 65.19.7 source that the only active call sites are
`TOTP.activate` (encrypt) and `TOTP.validate_code` (decrypt); the default hooks are
no-ops, so secrets were stored in plaintext (D14).
**Decision.**
- `apps/accounts/secret_box.py`: Fernet (AES-128-CBC with HMAC-SHA256, authenticated)
  via `cryptography`'s `MultiFernet`. Stored format `ix1:<token>`; the prefix prevents
  double encryption and marks legacy plaintext.
- Keys: `IMPACTX_MFA_ENCRYPTION_KEYS` (comma-separated, **newest first**), separate from
  `DJANGO_SECRET_KEY`. The first key encrypts, all keys decrypt, so rotation never
  locks users out.
- Production refuses to start with no keys, an invalid key, or the non-production key.
  Development and test fall back to `NON_PRODUCTION_MFA_KEY`, derived from a public
  label, which protects nothing by design. Reusing `DJANGO_SECRET_KEY` is impossible
  by construction (a Fernet key is 44 characters; the secret key must be at least 50).
- **Fail closed:** plaintext, tampered or undecryptable values never authenticate. The
  form returns the generic "incorrect code"; the event is audited as
  `mfa.secret_unavailable` and logged at ERROR, without content.
- Migration `accounts/0003_encrypt_mfa_secrets` encrypts existing plaintext secrets,
  idempotently. The `encrypt_mfa_secrets` command offers `--check` (exits non-zero if
  action is needed) and `--rotate` (re-encrypt under the newest key). Both are audited
  (`mfa.secrets_maintained`) with counts only.
**Consequences.** Losing **all** keys makes every authenticator unusable; each user would
need an MFA reset and re-enrolment (OPERATIONS §14). Keys must be backed up separately
from database backups. A database backup without the keys no longer exposes TOTP seeds.

## ADR-023 Email must be configured explicitly, or explicitly disabled — Accepted (Phase 2c)

**Decision.** Production requires `EMAIL_HOST` (not localhost) and a valid, non-local
`DEFAULT_FROM_EMAIL` (`EMAIL_HOST_USER` and `EMAIL_HOST_PASSWORD` together or neither),
**or** `IMPACTX_EMAIL_DISABLED=true`. In disabled mode: registration and security
notifications must be off (startup error otherwise). allauth's change notifications
(password changed or reset, email changed, authenticator added or removed) cannot be
delivered: `AccountAdapter.send_notification_mail` records each as `notify.skipped`
(reason `email_disabled`) and lets the change itself complete. POSTs to
email-dependent endpoints (password reset, email management, signup) are refused up
front with an audited 503 for every input, so the refusal is not an
account-existence oracle. Any other send attempt raises `EmailDeliveryDisabledError`,
which becomes the same audited 503. Nothing is dropped without a record. The previous
localhost fallback is gone.

## ADR-024 Trusted-proxy safety without guessing the platform — Accepted (Phase 2c)

**Decision.** allauth resolves client IPs: with `ALLAUTH_TRUSTED_PROXY_COUNT=N>0` it
takes the N-th address from the right of `X-Forwarded-For` (the one our own proxy
appended); with 0 it uses `REMOTE_ADDR` and ignores forwarding headers. Production
accepts only 0–3. Deploy checks flag contradictions: `impactx.W002` (TLS proxy trusted
but count 0: per-IP limits become global), `impactx.W003` (count > 0 but proxy HTTPS
not trusted), `impactx.W004` (a verbatim client-IP header is configured).
**Not decided here:** the correct count. It depends on the hosting platform (D13).
**Known behaviour:** when the header has fewer hops than configured (traffic bypassing
the proxy), allauth raises `ImproperlyConfigured`, so the app must be reachable **only**
through the proxy. Audit IP resolution falls back to `REMOTE_ADDR` instead of failing.

## ADR-019 amendment — session maintenance (Phase 2c)

`manage.py purge_sessions [--dry-run]` removes expired sessions, tracking rows whose
session is gone, and sessions that can no longer authenticate (password changed,
account suspended, user deleted). It never touches active sessions, is idempotent, and
is audited (`session.purged`, counts only). **No scheduler is configured yet**; until one
is, it runs only when an operator runs it (OPERATIONS §13).

---

## Open decisions (owner input required)

| # | Decision | Why it matters | Placeholder now |
|---|---|---|---|
| D1 | ~~Approve ADR-011~~ | Approved 2026-10-10 | — |
| D2 | Hosting platform and region | Latency, cost, data residency, managed Redis/PostgreSQL, backup features | None; not deployed |
| D3 | Production domain | HSTS, cookies, security.txt, email links | `example.test` in tests |
| D4 | Transactional email provider (with DPA) | Verification, reset and security-notification emails; blocks opening registration | SMTP placeholders; console/locmem backends locally |
| D5 | Security contact address | Vulnerability reporting, security.txt | Pending in SECURITY.md |
| D6 | Legal review: NDPA 2023 (DPO, registration, lawful basis, retention), consent for any under-18 participants, privacy notice, terms | Must precede any real data collection or opening registration | Registration closed; no founder data |
| D7 | Eligibility criteria and the relationship with BYU-Pathway (naming, any endorsement) | Public copy must not imply endorsement | Copy says "starting with BYU-Pathway students in Nigeria" only |
| D8 | Funding programme terms (source of funds, regulation, who decides) | Fund stage copy and workflows | Copy states funding is not currently offered |
| D9 | AI provider and data-processing terms | Phase 6 | Disabled |
| D10 | Git remote: repository visibility and collaborator access | `origin` → `github.com/frankchikako-tech/ImpactX` exists; `9466071` was pushed 2026-10-11 (local reflog) and Dependabot is active. Whether the repository is private and who can access it is **unverified** | Local commits `029dfad`, `cd8eba3`, `9466071`; Phase 2c uncommitted |
| D11 | Enable the breached-password check: approve HIBP range API (third party) or fund a local corpus | ASVS 6.2.12 | Built, **off** (`IMPACTX_BREACHED_PASSWORD_CHECK=off`), ADR-020 |
| D12 | ~~Session inactivity timeout~~ | Implemented with defaults 30 min / 15 min privileged (ADR-019); confirm or adjust | Configurable via env |
| D13 | Number of trusted reverse proxies on the chosen platform (`ALLAUTH_TRUSTED_PROXY_COUNT`) | A wrong value lets clients spoof IPs, evade rate limits and skew detection | 0 (trust none); range-checked 0–3; deploy checks flag contradictions (ADR-024) |
| D14 | ~~Encrypt TOTP secrets~~ → **where the keys live** | Implemented (ADR-022); the secret manager holding `IMPACTX_MFA_ENCRYPTION_KEYS` depends on D2 | Env var; keys required in production |
| D17 | Scheduler for `purge_sessions` (platform cron, a worker, or similar) | Expired sessions accumulate until purged | Not scheduled; run manually |
| D18 | Choose real email configuration or explicit disabled mode for the first deployment | ADR-023 forces an explicit choice | Neither configured |
| D19 | Audit-log retention period and IP-address retention, reconciled with the append-only trigger (archive or partition-drop procedure under a separate DB role) | OPERATIONS §3 drafts 12 months, but the trigger blocks every DELETE, so the policy cannot currently be met | Kept indefinitely; legal input needed (D6) |
| D20 | Independent security review and penetration test before real users | All current evidence comes from the project's own tests | Not scheduled |
| D15 | Enable security notification emails once D4 is resolved | Users learn of suspicious activity | Off in production; events audited |
| D16 | MFA policy for non-staff roles: founders, mentors, partners and reviewers (reviewers at minimum before Phase 4 review features) | Founders' private data and reviewers' access to evidence; ASVS 6.3.3 (L2) | MFA mandatory only for Staff and Administrator; optional for everyone else |
