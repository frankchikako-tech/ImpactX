# ImpactX threat model

Version 0.4, 2026-10-16 (Phase 2c: verification and hardening closure). Method: asset- and boundary-driven, using STRIDE
prompts per boundary. Review at the start of every phase and whenever a new trust
boundary appears (file uploads, AI provider, payments, partner integrations).

Status key: **Implemented** (control exists and is tested) · **Partial** · **Planned (Pn)**
(planned for roadmap phase *n*) · **Process** (operational, not code).

## 1. Assets

| ID | Asset | Sensitivity | Notes |
|---|---|---|---|
| A1 | Founder identity and contact data | High (personal data, NDPA 2023) | Includes students, some possibly minors at the margins; eligibility rules must define age |
| A2 | Private venture data: problems, interviews, financials, plans | High (commercially sensitive) | Customer-interview notes may contain *third-party* personal data |
| A3 | Evidence files and verification records | High | Integrity matters as much as confidentiality |
| A4 | Review, progression and funding decisions | High (integrity, fairness) | Must be attributable and auditable |
| A5 | Credentials, sessions, MFA secrets, reset tokens | Critical | |
| A6 | Staff and admin accounts | Critical | Highest-value target |
| A7 | Audit logs | High (integrity) | Must resist tampering by the people being audited |
| A8 | Secrets: Django key, DB, Redis, storage, AI and email keys | Critical | |
| A9 | Public Founder Journals | Low confidentiality, high integrity | Published only with consent; consent must be revocable |
| A10 | AI prompts, context and outputs | High | Can contain A1–A3 |
| A11 | Backups | Critical | Contain everything above |
| A12 | Brand and trust | High | Defacement or false funding claims would harm founders |

## 2. Actors

Anonymous visitors · founders · team members of a venture · mentors · reviewers ·
employers and corporate partners · sponsors · programme staff · administrators ·
platform engineers · external AI provider · email provider · hosting provider ·
attackers (opportunistic, credential-stuffing, targeted, or a malicious insider).

## 3. Trust boundaries

```
[Internet] ─B1─▶ [TLS proxy/LB] ─B2─▶ [Django app] ─B3─▶ [PostgreSQL]
                                         │   ├─B4─▶ [Redis]
                                         │   ├─B5─▶ [Object storage: private files]   (P3)
                                         │   ├─B6─▶ [AI provider API]                  (P6)
                                         │   └─B7─▶ [Email provider]                   (P2)
                                         └─B8─ role boundary inside the app: founder ↔ mentor ↔ reviewer ↔ staff ↔ admin
                                         └─B9─ venture boundary inside the app: venture A ↔ venture B
[Engineers / CI] ─B10─▶ [Repo, CI secrets, deploy pipeline, production consoles]
```

B8 and B9 are the most important boundaries. Most realistic data breaches in a platform
like this are authorisation bugs, not cryptographic failures.

## 4. Threats and mitigations

### 4.1 Account takeover, credential attacks, session theft (A5, A6)

| Threat | Mitigation | Status |
|---|---|---|
| Credential stuffing or brute force | Failed-login limits per IP (10/min) and per account (8/15 min) on shared Redis; generic error; dummy hash for unknown emails | Implemented (`test_rate_limits.py`) |
| Deliberate lockout of a victim | Short per-account window; successful password reset clears the counter | Implemented (`test_rate_limits.py::test_successful_password_reset_clears_account_lockout`) |
| Rate-limit bypass by IP spoofing | `X-Forwarded-For` ignored unless `ALLAUTH_TRUSTED_PROXY_COUNT` is set; IPv6 grouped by /64 | Implemented (`test_rate_limits.py::test_spoofed_forwarded_for_header_does_not_evade_ip_limit`) |
| Rate-limit store outage making limits vanish | Redis errors propagate; middleware returns audited 503 | Implemented (`test_rate_limits.py::test_auth_fails_closed_*`) |
| Weak passwords | Min 12 chars, common-password list, similarity, context-word list; no composition rules | Implemented (`test_accounts.py`); breached-password check open (D11) |
| Password hash cracking after a DB leak | Argon2id primary hasher, with transparent upgrade of legacy hashes | Implemented (`test_settings.py`) |
| Session hijack over the network | HTTPS-only, HSTS, `Secure` + `HttpOnly` + `SameSite=Lax` cookies, `__Host-` prefix | Implemented (`test_settings.py`) |
| Session fixation | Session key rotated on login; old session row deleted | Implemented (`test_auth_flows.py::test_login_succeeds_and_rotates_session_key`) |
| Login CSRF | CSRF token required on the login form | Implemented (`test_auth_flows.py::test_login_requires_csrf_token`) |
| Long-lived stolen sessions | 12 h absolute; ends with the browser; password change ends other sessions; suspension ends all | Implemented (`test_auth_flows.py`); idle timeout open (D12) |
| Account recovery abuse | Single-use, 1 h reset links; identical responses; unknown emails not mailed; per-email limit | Implemented (`test_auth_flows.py`, `test_rate_limits.py`) |
| Unverified or typo-squatted accounts | Mandatory email verification before sign-in and before any permission | Implemented (`test_auth_flows.py`, `test_access_roles.py`) |
| Open redirect after login | Local-path-only `next` | Implemented (`test_auth_flows.py::test_login_ignores_unsafe_redirects`) |
| Staff account takeover with a stolen password | Mandatory TOTP for Staff/Administrator; privileges only in sessions that passed MFA; no "trust this browser" | Implemented (`test_mfa.py`) |
| Session hijack of a privileged session | 15-min idle timeout; step-up (fresh code ≤ 5 min) before privileged actions; user and admin session revocation | Implemented (`test_sessions.py`, `test_mfa.py`) |
| MFA bypass via alternate routes (admin, reset, reused session) | Enforcement in `permissions_of`, not per view; reset never signs in | Implemented (`test_mfa.py::test_no_alternate_route_bypasses_mfa`, `::test_password_reset_does_not_bypass_mfa`) |
| TOTP or recovery-code replay / brute force | Used TOTP codes blocked per step; atomic single-use recovery codes; shared MFA rate limit (8 per 15 min) | Implemented (`test_mfa.py`); cross-connection concurrency is a PostgreSQL CI follow-up |
| Support-desk social engineering for MFA reset | Reset only by another administrator, with a recorded identity-check reason; grants nothing; ends sessions; notifies the user | Implemented (process: OPERATIONS §9) |
| Database leak exposing TOTP seeds | Fernet encryption with a dedicated key (ADR-022); fail closed on unreadable values | Implemented (`test_secret_box.py`); key storage depends on D2 |
| Global login lockout behind a proxy (all clients share the proxy IP) | Deploy check `impactx.W002`; range-checked proxy count | Partial: correct count needs the platform (D13) |
| Silent email failure blocking verification/recovery | Production requires explicit email config or explicit disabled mode (ADR-023) | Implemented (`test_settings.py`, `test_email_disabled.py`) |
| Phishing of TOTP codes (real-time relay) | Not prevented by TOTP. WebAuthn/passkeys would be | **Residual**; WebAuthn is a future option |

### 4.2 Broken authorisation, IDOR, cross-tenant leakage (A2–A4, B8, B9)

| Threat | Mitigation | Status |
|---|---|---|
| Guessing object IDs in URLs | UUID `public_id` routes only; integer IDs not routable | Implemented (`test_access_views.py::test_unknown_identifiers_return_404_not_500`) |
| Missing function-level checks | `permission_required` on every staff view; code-defined role table; deny by default | Implemented (`test_access_views.py`, `test_access_roles.py`) |
| Missing object-level checks | `can()` with registered policies; `get_object_for()` returns 404 and audits | Implemented for User; mandatory pattern for ventures (ARCHITECTURE §3a) |
| Self-escalation / privilege escalation | Services forbid self-modification; only `roles.assign` holders change roles; superuser flag grants nothing; `createsuperuser` disabled | Implemented (`test_access_roles.py`, `test_access_views.py`) |
| Mass assignment of role, owner or status | Explicit form allowlists; admin privilege fields read-only; sign-up form ignores extra fields | Implemented (`test_access_views.py::test_profile_ignores_privileged_and_identity_fields`, `test_auth_flows.py::test_signup_cannot_request_privileges`) |
| Cross-user email takeover | allauth scopes email actions to the session user | Implemented (`test_access_views.py::test_user_cannot_remove_or_take_over_another_users_email`) |
| Administrative lockout | Last administrator cannot be revoked or suspended | Implemented (`test_access_roles.py`) |
| Mentor or reviewer over-access | Assignment-based access: a reviewer sees only the ventures assigned to them, for a limited time | Planned (P4) |
| Cross-venture leakage | `for_user` querysets + venture object policies + per-resource test matrix | Planned (P3); pattern documented |

### 4.3 Injection and request forgery

| Threat | Mitigation | Status |
|---|---|---|
| XSS | Template auto-escaping; strict CSP (`default-src 'none'`, no `unsafe-inline`); no inline handlers; icon tag uses a fixed allowlist | Implemented (`test_security_headers.py`, `test_public.py`) |
| SQL injection | Django ORM only; ruff `S608` flags string-built SQL | Implemented (policy and lint) |
| CSRF | `CsrfViewMiddleware`, `SameSite=Lax`, `HttpOnly` CSRF cookie, `__Host-` prefix in prod; GET views are safe-method only | Implemented |
| Clickjacking | `X-Frame-Options: DENY` and CSP `frame-ancestors 'none'` | Implemented |
| SSRF (e.g. link previews, AI fetching URLs) | No server-side URL fetching. Any future fetcher gets an egress allowlist, blocks private and metadata IPs, and runs in a worker without internal network access | Planned (when needed) |
| Host-header attacks | Explicit `ALLOWED_HOSTS`; wildcard rejected in prod | Implemented (`test_settings.py`) |
| Log injection | Request IDs accepted only if they match `[A-Za-z0-9_-]{8,64}`; JSON logs | Implemented (`test_security_headers.py`) |

### 4.4 Malicious uploads and exposed documents (A3, B5) — Phase 3

Size limits at the proxy and in Django (request limits are already set) · extension *and*
content-type sniffing allowlist · re-encode images · no SVG or HTML uploads served inline ·
random object keys · private bucket outside web root · `Content-Disposition: attachment` ·
short-lived signed URLs issued only after an authorisation check · asynchronous malware
scanning, with files quarantined until clean. **Status: Planned (P3)**; `MEDIA_URL` is
deliberately non-public now.

### 4.5 Abuse: spam, scraping, enumeration, DoS

| Threat | Mitigation | Status |
|---|---|---|
| Signup or contact spam | Registration closed by default; 10/h per IP; mandatory verification | Implemented (`test_auth_flows.py`, `test_rate_limits.py`); CAPTCHA not added |
| User enumeration | Identical responses for login, sign-up and reset; dummy hash for unknown emails; lockouts apply to unknown identifiers too | Implemented for responses (`test_auth_flows.py`, `test_rate_limits.py`); timing equality not measured by tests |
| Email bombing via reset | Unknown addresses never emailed; 3/h per address; 10/h per IP | Implemented (`test_auth_flows.py`, `test_rate_limits.py`) |
| Scraping of public journals | Consent-only publication, rate limits, no bulk endpoints | Planned (P5) |
| Large request bodies or many fields | `DATA_UPLOAD_MAX_MEMORY_SIZE` 2 MiB, 500 fields, 10 files; proxy limits | Partial (app limits implemented) |
| Volumetric DDoS | Platform or CDN protection | Process (deployment) |

### 4.6 Supply chain (B10)

uv lockfile with hashes · 14-day release cooldown (`exclude-newer`), with a documented
Django-only exception for security releases · pip-audit in CI · Dependabot · GitHub
Actions pinned to commit SHAs · minimal workflow `permissions` · fonts self-hosted, no
runtime CDNs. **Status: Implemented.** Residual risk: a compromised package older than
the cooldown window, or a compromised maintainer of a pinned dependency.

### 4.7 Secrets and configuration

No secrets in the repo (`.gitignore`; placeholder-only `.env.example`) · production fails
closed on missing or weak config · `SECRET_KEY_FALLBACKS` enables rotation · log redaction
filter · error pages expose only a request ID. **Status: Implemented** (`test_settings.py`,
`test_logging.py`). Pending: a secret-scanning pre-commit hook and CI step (P2), and the
choice of a platform secret manager.

### 4.8 Database compromise, destructive operations, backups (A11)

Least-privilege DB roles (the app role cannot `DROP` or alter schema; migrations run under a
separate role) · TLS to the DB (`sslmode=require` by default) · encrypted automated backups
with point-in-time recovery · quarterly restore drills · soft delete plus retention jobs for
user data · no production data in dev or staging. **Status: Planned / Process** — see
[OPERATIONS.md](OPERATIONS.md).

### 4.9 AI-specific threats (A10, B6, B9)

| Threat | Mitigation | Status |
|---|---|---|
| Direct prompt injection by the user | Guardrail system prompt; the model has no privileges beyond the scope; outputs are suggestions | Implemented (interfaces, `test_ai_gateway.py`) |
| Indirect injection via documents or evidence | Untrusted content HTML-escaped inside fenced `<untrusted_data>` blocks; cannot close its own fence | Implemented (`test_ai_gateway.py`) |
| Cross-venture leakage in context or memory | Gateway rejects context whose `owner_venture_id` differs from the scope; retrieval enforces a venture filter; no cross-venture memory | Implemented (gateway); retrieval P6 |
| Excessive agency | Tools need registration *and* a per-scope grant; consequential tools cannot be registered; handlers re-check authorisation | Implemented |
| Data exfiltration via output (e.g. markdown image URLs) | Output rendered as escaped text; CSP `img-src 'self'` blocks external beacons | Implemented (CSP); renderer P6 |
| Cost exhaustion | Budget check before every call; default budget refuses; output-token cap | Implemented (interfaces); real budgets P6 |
| Provider retention or training on founder data | Provider disabled by default; ADR required before enabling; deploy check warns | Implemented (gate) |
| Over-reliance or hallucinated "facts" | `provenance=model_generated`, `verified=False` on every result; UI labelling; human decisions | Implemented (types); UI P6 |

### 4.10 Insider misuse, excessive staff access, audit tampering (A6, A7)

| Threat | Mitigation | Status |
|---|---|---|
| Staff exceeding duties | Staff role can view people only; no role changes, suspensions or audit access | Implemented (`test_access_views.py::test_staff_can_view_people_but_not_change_privileges_or_read_audit`) |
| Silent privilege changes | Every grant, revoke, suspension, reactivation and denied attempt audited with actor, target and request ID | Implemented (`test_access_roles.py`) |
| Audit tampering by application code | Model/queryset refuse update and delete | Implemented (`test_audit.py`) |
| Audit tampering via SQL | PostgreSQL triggers reject UPDATE, DELETE and TRUNCATE | Implemented; test runs on PostgreSQL in CI (skipped on SQLite locally) |
| Audit tampering by DB owner or superuser | Off-database write-once log storage; separate DB roles | **Outstanding**: requires platform (D2); limitation documented (ADR-014) |
| Secrets in audit records | Redaction, size cap, HMAC'd identifiers; end-to-end scan test | Implemented (`test_audit.py::test_no_secret_reaches_the_audit_table_during_full_flows`) |
| Unmonitored audit reading | Audit log admin-only; each view recorded | Implemented (`test_access_views.py`) |
| Break-glass access to private evidence | Separate reasoned and audited permission | Planned (P3/P4) |
| Periodic access reviews | Quarterly review of role assignments | Process (to adopt at launch) |

## 5. Residual risks (accepted for now)

1. **TOTP is phishable** by real-time relay. TOTP secrets are now encrypted at rest
   (ADR-022), but the key lives in the same runtime environment as the database
   credentials until a secret manager exists (D2/D14), and losing all keys forces
   MFA re-enrolment. MFA is optional for non-privileged roles.
2. **Audit records are tamper-resistant, not tamper-proof.** A database owner can drop the
   trigger; there is no off-database copy until log shipping is configured (D2).
3. **Redis outage = authentication outage** (deliberate fail-closed, ADR-015).
4. The breached-password check is built but off (D11). Security emails are off until a
   provider is approved (D4/D15). Recovery-code use relies on an internal allauth API
   (`record_authentication`), pinned by tests.
5. Timing equality between known and unknown accounts relies on allauth's dummy hash; it
   is not measured by automated tests.
6. Rate limits are per process when the in-memory cache is used (development and tests
   only); production refuses to start without Redis.
7. The controls have been tested by the team that built them; no independent review or
   penetration test has been performed.
8. Local development uses SQLite; PostgreSQL behaviour (including the audit trigger) is
   verified only in CI, which has not yet run (no remote). Concurrent recovery-code
   consumption across connections is untested, and one earlier test failure remains
   unexplained (see the ASVS_CHECKLIST verification record).
9. The CSP allows `data:` images (needed for some SVG patterns). Revisit when uploads exist.
10. Content-honesty rules (no guaranteed funding) are enforced by tests on the landing page
   only; future pages need equivalent checks.
11. No WAF, CDN or DDoS protection until a hosting platform is chosen.
12. Legal and regulatory questions (NDPA 2023 registration and DPO, consent for minors,
   funding regulation) need qualified legal advice. They are recorded as open decisions.
