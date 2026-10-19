# ImpactX architecture

Status: Phase 2 (identity, access control, audit), 2026-10-10. Decisions are recorded in
[DECISIONS.md](DECISIONS.md).

## 1. Goals that shape the architecture

1. **Protect private founder data**, including evidence, financials and identity, with
   object-level authorisation enforced on the server.
2. **Treat AI as a first-class but constrained capability**: Python-native, behind one
   gateway, isolated per venture.
3. **Let a small team change it safely for years**: one codebase, one deployable, typed,
   tested, with conventional tooling.
4. **Keep operating cost low** for an early-stage programme in Nigeria. Pages must be
   fast on mid-range Android phones and inconsistent mobile networks.
5. **Leave room to grow into** mentors, sponsors, reviewers, corporate challenges,
   funding workflows and portfolio analytics.

## 2. Chosen stack

| Concern | Choice | Why |
|---|---|---|
| Language | Python 3.12 | Main language for AI and data work; one language end to end |
| Framework | Django 6.1 | Mature auth, ORM, migrations, admin, CSRF, a native CSP middleware and a strong security track record |
| Architecture | Modular monolith | One deployable with enforced module boundaries (ADR-001) |
| Database | PostgreSQL (prod, staging, CI); SQLite for local dev only | Constraints, transactions, JSONB, full-text search, row-level security available later |
| Authentication | django-allauth 65.19.7 (`account` only) | Maintained flows for verification, reset, throttling and enumeration resistance (ADR-011) |
| Cache / rate limits | Redis over TLS (required in production) | Shared counters across workers; fails closed (ADR-015) |
| UI | Django templates and a hand-built CSS design system; progressive enhancement | Strict CSP, no JS build chain, fast first paint on low-end devices (ADR-003) |
| Static files | WhiteNoise with hashed, compressed manifest | No separate static server needed; can sit behind a CDN later |
| App server | Gunicorn behind a TLS-terminating proxy or platform load balancer | Standard and well understood |
| Dependencies | uv with a committed lockfile and a 14-day release cooldown | Reproducible builds; supply-chain hygiene (ADR-005) |
| Quality | pytest, ruff (including bandit rules), mypy strict, pip-audit, Dependabot | Automated in CI |

## 3. Module boundaries

```
config/                 settings (base / development / test / production), urls, wsgi/asgi
apps/
  core/                 cross-cutting: request IDs, security headers, JSON logging with
                        redaction, health probes, error views, system checks, UI template tags
  accounts/             identity: custom User (email login, UUID public_id), allauth adapter,
                        self-service pages, password validators, bootstrap_administrator command
  access/               authorisation: roles, permission table, object policies, privilege-
                        changing services, staff console, restricted Django admin site
  audit/                append-only security audit trail, signal receivers, recording service
  public/               public marketing pages; no personal-data collection
  ai/                   the ONLY place model providers are called (gateway, providers, types)
templates/              base layout, partials, error states, page templates
static/                 design system CSS, page CSS, self-hosted fonts, SVG brand assets
tests/                  unit, integration, authorisation and security regression tests
docs/                   architecture, threat model, security, ADRs, roadmap, operations
```

Planned modules (see ROADMAP): `ventures` (workspaces, problems, experiments, milestones),
`evidence` (submissions, files, verification), `reviews` (human review queues, decisions),
`journals` (consent-based public journals), `mentors`, `programmes` (cohorts, challenges,
partners), `funding` (applications, panels; never automated disbursement), `audit`,
`notifications`, `reports`.

**Rules:**
- A module owns its models. Other modules call its service functions (`services.py`)
  or selectors (`selectors.py`) and do not query its tables directly.
- Authorisation lives in each module's services and selectors, using shared helpers that
  `core` will provide in Phase 2. Views stay thin.
- Cross-module events (for example "evidence verified") go through explicit function
  calls or, later, Django signals or an outbox, never hidden side effects in models.
- `ai` depends on nothing domain-specific. Domain modules build an `AIScope` after their
  own authorisation and pass only the context they are allowed to share.

## 3a. Identity, authorisation and audit (Phase 2)

### Authentication (`apps/accounts`, django-allauth)

| Flow | Behaviour |
|---|---|
| Sign-up | Off unless `IMPACTX_SIGNUP_ENABLED=true`. Email and password only. New users get the Founder role and nothing else. |
| Verification | Mandatory: no sign-in until the primary email is verified. HMAC confirmation links expire after 1 day. |
| Login | Email and password through allauth's backend only (it runs a dummy hash for unknown emails). Session key rotated on login; session ends with the browser and lasts at most 12 h. |
| Logout | POST only (CSRF-protected). |
| Password reset | Link token from Django's generator: single use (bound to the password hash and last login), 1 h lifetime. Identical response for known and unknown emails; unknown addresses are not emailed. |
| Password change | Requires the current password. All other sessions end (session auth hash); the user is emailed. |
| Email change | One address per account; requires recent reauthentication and re-verification; the user is notified. |
| Redirects | `next` accepted only as a local path (adapter `is_safe_url`); absolute, scheme-relative and backslash URLs are rejected. |

There is a single authentication pathway (email and password through allauth). The Django
admin login redirects to it, and there are no API tokens, social logins or phone codes.

### Authorisation (`apps/access`)

1. **Authentication is not authorisation.** An authenticated user has no permissions
   unless they are active **and** their primary email is verified.
2. **Function level:** `has_perm(user, perm)`, derived from active `RoleAssignment` rows
   and the code-defined table in `roles.py`:

   | Role | Global permissions |
   |---|---|
   | Founder, Mentor, Partner, Reviewer | self-service only (object powers arrive with their modules) |
   | Staff | self-service, `staff.console`, `users.view` |
   | Administrator | the above plus `users.suspend`, `roles.assign`, `audit.view`, `admin.site` |

3. **Object level:** `can(user, action, obj)` dispatches to a policy registered per model
   (`object_policies.py`). Unregistered types are denied. Views fetch objects with
   `get_object_for(request, queryset, action, **lookup)`, which returns **404** both for
   missing objects and for objects the user may not act on (no existence oracle), and
   audits the denial.
4. **Field level:** forms are explicit allowlists (e.g. `ProfileForm` edits only
   `full_name` and `preferred_name`). Admin privilege fields are read-only. Identifiers
   come only from the URL and the session, never from hidden fields.
5. **Privilege changes** go only through `services.py` (`grant_role`, `revoke_role`,
   `suspend_user`, `reactivate_user`). Each call re-authorises (`roles.assign` /
   `users.suspend`), forbids self-modification, protects the last administrator, and
   audits success and denial. Denials are recorded outside the transaction so a rollback
   cannot erase them. Console actions also require recent reauthentication.
6. **Django admin** is restricted to the Administrator role (`ImpactXAdminSite`), signs in
   through allauth, and cannot add or delete users, edit privilege fields or edit
   role assignments. `is_superuser` grants nothing in ImpactX and is never set.

**How venture-specific permissions will work (Phase 3 onwards).** Each new model that
holds private data must:

1. expose a UUID `public_id` and never route by integer PK;
2. provide a queryset method `for_user(user)` that returns only rows the user may see
   (owner or member via `VentureMembership`, or a reviewer with an active, time-boxed
   assignment), and use it for every list;
3. register an object policy (`@register_object_policy(Venture)`) answering each action
   (`view`, `edit`, `submit_evidence`, `review`, ...) from memberships and assignments;
4. fetch single objects only through `get_object_for(...)`;
5. ship an authorisation test matrix (owner, other founder, mentor, assigned or
   unassigned reviewer, staff, administrator, anonymous) that includes identifier
   tampering. Staff and administrators get **no** implicit access to venture evidence;
   break-glass access will be a separate, reasoned and audited permission.

### Audit (`apps/audit`)

`record()` is the only writer. Events cover login success and failure, logout, sign-up,
blocked sign-up, rate-limit hits, password change, reset requested and completed, email
confirmed, added, removed and changed, role granted, revoked and denied, access denied,
suspension and reactivation, profile updates, audit-log views and shared-store outages.
Each row holds the type, outcome, UTC timestamp, actor and target `public_id`, request
ID, client IP and small redacted metadata. Integrity layers and limitations are covered
in ADR-014. Only administrators (`audit.view`) can read the log, and every read is
itself recorded.

### Rate limiting (allauth on Redis)

| Action | Limit |
|---|---|
| login (all attempts) | 30/min per IP |
| login_failed | 10/min per IP **and** 8 per 15 min per account identifier |
| signup | 10/h per IP |
| reset_password | 10/h per IP **and** 3/h per email |
| reset_password_from_key | 20/h per IP |
| confirm_email (resend) | 1 per 3 min per email |
| change_password / manage_email / reauthenticate | 5 / 10 / 10 per min per user |

IP addresses come from `REMOTE_ADDR` unless `ALLAUTH_TRUSTED_PROXY_COUNT` says how many
proxy hops to trust. Per-account limits apply to unknown identifiers too, so they reveal
nothing. If the store is unreachable, requests fail with 503 rather than skipping the
check (ADR-015).

### Privileged-account hardening (Phase 2b, ADR-018 to ADR-021)

```
login → password → [has TOTP?] → allauth MFA stage (TOTP or ImpactX recovery code)
                                      │ records {"method": "mfa"} in the session
request → PrivilegedSessionMiddleware sets user._impactx_session_mfa
        → policy.permissions_of: privileged role perms only if TOTP exists AND session MFA
        → views: permission_required → (withheld? redirect to Security, audited)
        → sensitive POSTs: fresh_authentication_required / step-up middleware (MFA ≤ 5 min)
```

- `apps/accounts/mfa.py`: recovery codes (hashed, atomic single use), MFA forms and
  adapter. `apps/accounts/sessions.py`: session inventory and revocation.
  `apps/accounts/middleware.py`: idle timeout and absolute lifetime.
  `apps/accounts/breached.py`: breached-password validator.
- `apps/audit/detection.py` and `notifications.py`: suspicious-login signals and
  throttled user notifications.
- Middleware order: … Authentication → allauth Account → Messages → IdleTimeout →
  PrivilegedSession (both need sessions, auth, allauth records and messages;
  `tests/test_settings.py` pins the order).

### Hardening closure (Phase 2c, ADR-022 to ADR-024)

- `apps/accounts/secret_box.py`: Fernet/MultiFernet encryption of TOTP secrets through
  allauth's `MFAAdapter.encrypt`/`decrypt` hooks; `ix1:` prefix; fail closed.
  Migration `accounts/0003` plus the `encrypt_mfa_secrets` command.
- `apps/core/mail.py` and `EmailAvailabilityMiddleware`: explicit email-disabled mode.
- `apps/core/checks.py`: deploy checks for proxy consistency (W002–W004).
- `purge_sessions` command for session hygiene (not scheduled; D17).

### Sessions

Server-side database sessions. `HttpOnly`, `SameSite=Lax`, `Secure` with the `__Host-`
prefix in production. Rotated on login. Absolute lifetime 12 h, and the cookie ends when
the browser closes. Unlimited concurrent sessions per account. A password change ends
all other sessions, and suspension makes every session unusable on its next request.
Idle timeout, session inventory and revocation: see ADR-019.

## 4. Request and data flow

```
Browser ──HTTPS──▶ TLS proxy / LB ──▶ Gunicorn ──▶ Django middleware chain ──▶ view ──▶ service ──▶ ORM ──▶ PostgreSQL
                                                    │
                                                    ├ RequestID (correlation, log-injection-safe)
                                                    ├ SharedStoreUnavailable (Redis down → audited 503, never "unlimited")
                                                    ├ SecurityMiddleware (HSTS, SSL redirect, nosniff, COOP, referrer)
                                                    ├ WhiteNoise (hashed static files)
                                                    ├ CSP (strict, per-request nonce available)
                                                    ├ SecurityHeaders (Permissions-Policy, CORP, no-store when signed in)
                                                    ├ Sessions → CSRF → Authentication → allauth Account → Messages → X-Frame-Options
```

**Private data path (Phase 2 onwards):** view → `require_login` → service obtains the
object through an ownership-scoped queryset → permission check against the user's role
*for that venture* → action → audit event for sensitive operations → response with
`Cache-Control: no-store`.

**Files (Phase 3):** upload → size limit at the proxy and in Django → content sniffing
plus an extension allowlist → random object key → private bucket (never web-root) → malware
scan queue → served only through an authorising view that issues a short-lived signed URL.

## 5. AI architecture

```
domain service (authorised) ──AIScope + ContextItems──▶ AIGateway ──▶ ModelProvider (abstract)
                                                          │  1. venture isolation check
                                                          │  2. untrusted content escaped and fenced
                                                          │  3. budget check (fails closed by default)
                                                          │  4. guardrail system prompt
                                                          │  5. tool registry: granted + non-consequential only
                                                          │  6. usage recorded, metadata-only logging
                                                          ▼
                                                   AIResult (provenance=model_generated, verified=False)
```

- Phase 1 ships `DisabledProvider` (default; every call fails closed) and `EchoTestProvider`
  (offline; refused outside development and test).
- Adding a real provider requires a data-processing review in DECISIONS.md: retention,
  training use, region, sub-processors and a DPA. The deploy check warns whenever a
  provider is enabled.
- Retrieval (Phase 6) will run per-venture queries under the same authorisation as the UI.
  There will be no shared vector index across ventures without a venture filter enforced in
  the query layer, and no long-term "memory" that spans ventures.
- Consequential outcomes (funding, eligibility, progression, verification) cannot be
  registered as executable tools. The AI may draft a *proposal* that enters a human
  review queue.
- Output is rendered as escaped text (or sanitised Markdown later) and is never treated as
  HTML or as instructions to the application.
- Evaluation datasets and quality metrics come before each AI feature launch (Phase 6).

## 6. Environments and configuration

| Environment | Settings module | Database | Notes |
|---|---|---|---|
| development | `config.settings.development` | SQLite (or `DATABASE_URL`) | DEBUG on, console email, insecure dev key clearly labelled |
| test | `config.settings.test` | in-memory SQLite locally, PostgreSQL in CI | Same middleware and headers as production |
| staging | `config.settings.production` + `IMPACTX_ENVIRONMENT=staging` | PostgreSQL | Synthetic data only; `noindex` |
| production | `config.settings.production` | PostgreSQL (TLS) | Fails closed on missing or unsafe config |

All configuration comes from environment variables (see `.env.example`). Production
refuses to start without a strong `DJANGO_SECRET_KEY`, explicit `DJANGO_ALLOWED_HOSTS`,
a PostgreSQL `DATABASE_URL`, `REDIS_URL` and a non-default admin path, or if
`DJANGO_DEBUG` is set. These conditions are covered by `tests/test_settings.py`.

## 7. Deployment approach (not yet deployed)

Recommended target: a managed container platform or PaaS in a region with acceptable
latency to Nigeria, with managed PostgreSQL (automated encrypted backups and
point-in-time recovery), managed Redis, private object storage and platform-managed TLS.
The provider choice is pending (see DECISIONS.md, "Open decisions").

Release process: CI green → build image from the lockfile → `migrate` (backwards-compatible
migrations only) → `collectstatic` → rolling restart → readiness probe on `/health/ready`
→ smoke test. Rollback means redeploying the previous image; destructive migrations follow
a two-step expand/contract pattern.

## 8. Trade-offs accepted

- **Monolith vs services.** Simpler operations and consistent transactions, at the cost of
  scaling everything together. We revisit only with evidence, such as AI workloads needing
  independent scaling. The first candidate to split out is a background worker for AI and
  file scanning, not a microservice.
- **Server-rendered vs SPA.** Less client-side interactivity out of the box. In return:
  strict CSP, smaller attack surface, better performance on low-end devices and one
  language. Rich interactions can be added as small, nonce-free, self-hosted JS modules.
- **SQLite locally.** Faster onboarding, with a risk of PostgreSQL-specific behaviour
  differing. CI runs every test on PostgreSQL to catch this.
- **Django 6.1 instead of 5.2 LTS.** Native CSP and the new `MAILERS` API, but the release
  must be upgraded to 6.2 LTS (expected April 2027) before 6.1 support ends.
