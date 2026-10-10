# ImpactX threat model

Version 0.1, 2026-10-10 (Phase 1). Method: asset- and boundary-driven, using STRIDE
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
| Credential stuffing or brute force | Throttling per account and per IP via a shared Redis cache; generic error messages | Planned (P2); Redis is already mandatory in prod |
| Weak passwords | Minimum length 12, common-password and similarity validators | Implemented (`test_accounts.py`) |
| Password hash cracking after a DB leak | Argon2id primary hasher, with transparent upgrade of legacy hashes | Implemented (`test_settings.py`) |
| Session hijack over the network | HTTPS-only, HSTS, `Secure` + `HttpOnly` + `SameSite=Lax` cookies, `__Host-` prefix | Implemented (prod settings, tested) |
| Session fixation | Django rotates the session key on login | Implemented (framework) |
| Long-lived stolen sessions | 12-hour session lifetime; logout everywhere on password change | Partial; full flow P2 |
| Account recovery abuse | Single-use, time-limited reset tokens; no account-existence disclosure; notify on change | Planned (P2) |
| Staff account phishing | Mandatory MFA (TOTP/WebAuthn) for every staff and reviewer role; admin at a non-default path | Partial (path enforced); MFA P2 |

### 4.2 Broken authorisation, IDOR, cross-tenant leakage (A2–A4, B8, B9)

| Threat | Mitigation | Status |
|---|---|---|
| Guessing object IDs in URLs | UUID `public_id` exposed, integer PKs internal only | Implemented (User); pattern mandatory for all models |
| Missing object-level checks | Ownership-scoped querysets (`for_user`), a central permission service, deny by default | Planned (P2), mandated in CLAUDE.md |
| Mass assignment of role, owner or status | Explicit form/serializer field allowlists; privileged fields never accepted from clients; `create_user` ignores privilege flags | Partial (`test_accounts.py`) |
| Mentor or reviewer over-access | Assignment-based access: a reviewer sees only the ventures assigned to them, for a limited time | Planned (P4) |
| Regressions | An authorisation test matrix per resource (owner / other founder / mentor / reviewer / staff / anonymous) | Planned (P2) |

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
| Signup or contact spam | Rate limits, email verification, a privacy-respecting challenge if needed | Planned (P2) |
| User enumeration | Identical responses and timing for "account exists" vs "doesn't exist" on login, signup and reset | Planned (P2) |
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

Role separation (support staff ≠ reviewers ≠ admins) · break-glass access to private
evidence, with a stated reason and audit · append-only audit table (no update or delete
permission for the app role; later streamed to external storage) · periodic access reviews
· Django admin restricted to a small group with MFA. **Status: Planned (P2–P4).**

## 5. Residual risks (accepted for now)

1. No authentication flows exist yet, so throttling, MFA and audit are designed but not built.
2. Local development uses SQLite; PostgreSQL behaviour is verified only in CI.
3. The CSP allows `data:` images (needed for some SVG patterns). Revisit when uploads exist.
4. Content-honesty rules (no guaranteed funding) are enforced by tests on the landing page
   only; future pages need equivalent checks.
5. No WAF, CDN or DDoS protection until a hosting platform is chosen.
6. Legal and regulatory questions (NDPA 2023 registration and DPO, consent for minors,
   funding regulation) need qualified legal advice. They are recorded as open decisions.
