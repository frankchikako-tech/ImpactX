# OWASP ASVS 5.0.0 — preliminary verification checklist

Target level: **ASVS Level 2** for the whole platform (it will process sensitive personal
and commercial data), with **Level 3** controls for administrative functions and audit
logging.

This is a *preliminary, chapter-level* mapping made in Phase 1. It records what exists
now and the evidence for it. **Action for Phase 2:** map each row to the exact
requirement IDs in the official ASVS 5.0.0 document
(https://github.com/OWASP/ASVS/tree/v5.0.0) and add any requirements not yet covered.
Requirement IDs are deliberately not quoted here until that verbatim mapping is done.

Status: ✅ Implemented with evidence · 🟡 Partial · ⏳ Planned (phase) · ➖ Not applicable yet

| ASVS 5.0.0 chapter | Control in ImpactX | Status | Evidence |
|---|---|---|---|
| **V1 Encoding & Sanitization** | Context-aware output encoding via Django auto-escaping; no `mark_safe` on user data | ✅ | Templates; ruff `S308` lint; `apps/core/templatetags/ui.py` uses a fixed allowlist |
| | Parameterised queries only | ✅ | ORM only; ruff `S608`; CLAUDE.md rule 5 |
| | Untrusted text escaped before being placed in LLM prompts | ✅ | `tests/test_ai_gateway.py::test_untrusted_content_cannot_break_out_of_its_data_block` |
| **V2 Validation & Business Logic** | Server-side validation; safe-method-only public views | 🟡 | `test_public.py::test_public_pages_reject_writes`; forms arrive in P2 |
| | Anti-automation and rate limits on business flows | ⏳ P2 | Redis mandatory in prod (`test_settings.py`) |
| **V3 Web Frontend Security** | Strict CSP, no unsafe-inline/eval, no third-party origins | ✅ | `test_security_headers.py::test_strict_content_security_policy` |
| | X-Content-Type-Options, Referrer-Policy, COOP, CORP, Permissions-Policy, frame-ancestors/XFO | ✅ | `test_security_headers.py::test_standard_security_headers` |
| | HSTS (1 year, includeSubDomains); cookie `Secure`, `HttpOnly`, `SameSite`, `__Host-` | ✅ | `test_settings.py::test_valid_production_config_loads_with_secure_defaults`; `test_session_and_csrf_cookies_are_http_only` |
| | CSRF protection | ✅ | `CsrfViewMiddleware` in `config/settings/base.py`; custom failure view |
| | No inline script/handlers in templates | ✅ | `test_public.py::test_home_has_no_inline_scripts_or_styles` |
| **V4 API & Web Service** | — | ➖ | No API yet; health endpoints reveal no internals (`test_health.py`) |
| **V5 File Handling** | Request and upload size limits | 🟡 | `test_settings.py::test_request_size_limits_are_set` |
| | Type/content validation, private storage, signed URLs, malware scan | ⏳ P3 | THREAT_MODEL §4.4 |
| **V6 Authentication** | Argon2id primary hasher | ✅ | `test_settings.py::test_argon2_is_primary_hasher_outside_tests`; deploy check `impactx.E003` |
| | Password length ≥ 12, common-password checks | ✅ | `test_accounts.py::test_password_policy_rejects_short_and_common_passwords` |
| | Breached-password check, throttling, MFA, secure recovery, enumeration resistance | ⏳ P2 | ADR-011 |
| **V7 Session Management** | Bounded session lifetime (12h); rotation on login (framework) | 🟡 | `config/settings/base.py` |
| | Logout and password-change invalidation; session listing | ⏳ P2 | |
| | Authenticated responses not cached | ✅ | `test_security_headers.py::test_authenticated_responses_are_not_cached` |
| **V8 Authorization** | Privilege flags cannot be set via the user-creation path | ✅ | `test_accounts.py::test_create_user_cannot_escalate_privileges` |
| | Non-enumerable public identifiers | ✅ | `User.public_id` UUID; `test_accounts.py` |
| | Object-level authorisation and role separation | ⏳ P2 | CLAUDE.md rule 1; THREAT_MODEL §4.2 |
| | AI tool authorisation and least privilege | ✅ | `test_ai_gateway.py::test_tools_require_explicit_grant`, `test_consequential_tools_cannot_be_registered` |
| **V9 Self-contained Tokens** | — | ➖ | No JWTs; server-side sessions only |
| **V10 OAuth & OIDC** | — | ➖ | Revisit if social login or SSO is added |
| **V11 Cryptography** | Framework crypto only; strong secret key enforced; key rotation via fallbacks | ✅ | `test_settings.py::test_production_refuses_unsafe_configuration` |
| **V12 Secure Communication** | HTTPS redirect, HSTS, TLS to PostgreSQL by default | ✅ | `production.py` (`SECURE_SSL_REDIRECT`, `sslmode=require`); test above |
| **V13 Configuration** | Production fails closed on missing or unsafe config; DEBUG impossible in prod | ✅ | `test_settings.py` (11 negative cases) |
| | Secrets only from the environment; placeholder `.env.example`; `.gitignore` | ✅ | Repo files; review |
| | Dependency audit, lockfile with hashes, cooldown, SHA-pinned actions | ✅ | CI `security` job; `pip-audit` run 2026-10-10: no known vulnerabilities |
| | `manage.py check --deploy` clean | ✅ | CI step; run locally 2026-10-10: 0 issues (1 documented silence, ADR-008) |
| | Separate admin path; admin MFA | 🟡 | Non-default path enforced in prod; MFA ⏳ P2 |
| **V14 Data Protection** | No personal data collected in Phase 1 | ✅ | `test_public.py::test_home_collects_no_personal_data` |
| | `Cache-Control: no-store` for authenticated pages | ✅ | See V7 |
| | Retention, deletion, export, consent for journals | ⏳ P2/P5 | ROADMAP |
| **V15 Secure Coding & Architecture** | Documented architecture, threat model and module boundaries | ✅ | `docs/` |
| | Type checking and security linting | ✅ | CI `quality` job (mypy strict, ruff `S`) |
| **V16 Security Logging & Error Handling** | Structured logs with request IDs; secret redaction | ✅ | `test_logging.py` |
| | Log-injection-safe correlation IDs | ✅ | `test_security_headers.py::test_unsafe_upstream_request_id_is_replaced` |
| | Generic error pages with no stack traces or internals | ✅ | `test_public.py::test_custom_404_is_safe`; `test_health.py::test_readiness_reports_unavailable_without_leaking_details` |
| | Security event logging and tamper-resistant audit trail | ⏳ P2 | |
| **V17 WebRTC** | — | ➖ | Not used |
