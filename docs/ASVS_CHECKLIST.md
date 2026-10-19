# OWASP ASVS 5.0.0 verification checklist

**Source:** requirement IDs and wording are taken from the official OWASP ASVS 5.0.0
release CSV (`OWASP_Application_Security_Verification_Standard_5.0.0_en.csv`, GitHub
release `v5.0.0_release`, 2025-05-30; SHA-256 `6124dba1…6cd5`), retrieved 2026-10-10.
**Target:** Level 2 overall; Level 3 for administration and audit.
**Last updated:** Phase 2b (privileged-account hardening), 2026-10-11.

**Status key**

- ✅ **Implemented & tested**: an automated test (cited) exercises the control.
- 🟢 **Implemented (config / by design)**: in place and inspectable, but no dedicated test.
- 🟡 **Partial**: part of the requirement is met; the gap is stated.
- ⛔ **Outstanding**: not implemented; the dependency is stated.
- ➖ **N/A**: the feature does not exist in ImpactX.

No item is marked as independently verified: all evidence comes from the project's own
tests. Tests marked "PostgreSQL only" run in CI, which has not run yet because no remote
is configured.

Test paths below are relative to `tests/`.

## Phase 2c verification record (2026-10-16, after review fixes; local Windows machine, SQLite, uncommitted)

| Check | Result |
|---|---|
| `pytest`, run 1 / run 2 | 317 passed, 4 skipped / 317 passed, 4 skipped |
| Skipped (PostgreSQL only; **not passes**) | `test_audit.py::test_database_rejects_raw_update_and_delete`; `test_concurrency_postgres.py` (3 tests: contended and simultaneous redemption, independent backends) |
| `ruff check` / `ruff format --check` | All checks passed / 112 files formatted |
| `mypy .` (strict) | No issues in 103 source files (after fixing one test typing error) |
| `makemigrations --check` · `uv lock --check` · `manage.py check` | No changes · consistent · no issues |
| `check --deploy` (production, email configured; and email-disabled mode) | No issues in both (1 documented silence: HSTS preload) |
| `collectstatic` (production storage) | Succeeded |
| `pip-audit --strict` runtime | No known vulnerabilities |
| `pip-audit --strict` all including dev | **Not completed**: network timeout reaching pypi.org (pip-audit queries an external vulnerability service). Before 2026-10-19 CI audited runtime dependencies only (`--no-dev`); a separate dev-dependency audit step now exists in the `security` job but has **not yet run** |

**PostgreSQL status:** the concurrency and trigger tests have **not executed anywhere**
(there is no local PostgreSQL, and no CI result has been observed). Cross-connection
recovery-code concurrency is therefore still **unverified**.

## Phase 2b verification record (2026-10-11, local Windows machine, SQLite)

| Check | Result |
|---|---|
| `pytest`, run 1 | 261 passed, 1 skipped (`test_audit.py::test_database_rejects_raw_update_and_delete`, PostgreSQL only) |
| `pytest`, run 2 | 261 passed, 1 skipped (same) |
| `ruff check` / `ruff format --check` | All checks passed / 103 files formatted |
| `mypy .` (strict) | No issues in 94 source files |
| `makemigrations --check --dry-run` | No changes detected |
| `uv lock --check` | Consistent (62 packages) |
| `manage.py check` (development settings) | No issues |
| `check --deploy --fail-level WARNING` (production settings, placeholder values) | No issues (1 documented silence: HSTS preload, ADR-008) |
| `collectstatic` (production storage) | Succeeded |
| `pip-audit --strict` (runtime; all including dev) | No known vulnerabilities (both) |

**Not yet verified:**
- **PostgreSQL-specific behaviour.** CI has never run (no remote). Unverified: the audit
  append-only trigger, `select_for_update` locking in `revoke_role`, and JSON-field
  lookups in detection.
- **Concurrent recovery-code consumption across database connections.** Single-use is
  tested sequentially (`test_mfa.py::test_recovery_code_consumption_is_atomic`); the
  atomic conditional UPDATE is reasoned, not tested, under true concurrency. Follow-up:
  OPERATIONS §12.
- **One earlier test failure remains unexplained.** A run of `tests/test_csp_pages.py`
  and `tests/test_settings.py` reported "1 failed, 38 passed" after about 8 hours of
  wall-clock time (the machine apparently slept mid-run). The failing test was not
  captured. Three later runs of the same files and of the full suite passed. A
  time-sensitive test (TOTP codes, session clocks) crossing the sleep is a plausible but
  unconfirmed cause. Treat it as a possible flaky test until CI history shows otherwise.

## V6 Authentication

| ID | L | Requirement (short) | Status | Evidence / gap |
|---|---|---|---|---|
| V6.1.1 | 1 | Documented anti-automation for credential attacks | ✅ | ARCHITECTURE §3a "Rate limiting", ADR-015; `test_rate_limits.py` |
| V6.1.2 | 2 | Documented context-specific word list | ✅ | `apps/accounts/validators.py` `CONTEXT_WORDS`; SECURITY §4 |
| V6.1.3 | 2 | All authentication pathways documented | 🟢 | Single pathway documented in ARCHITECTURE §3a |
| V6.2.1 | 1 | Minimum length ≥ 8 (15 recommended) | ✅ | Min 12 (ADR-017 deviation from 15): `test_accounts.py::test_password_policy_rejects_short_and_common_passwords` |
| V6.2.2 | 1 | Users can change their password | ✅ | `test_auth_flows.py::test_password_change_invalidates_other_sessions` |
| V6.2.3 | 1 | Change requires current and new password | ✅ | `test_auth_flows.py::test_password_change_requires_current_password` |
| V6.2.4 | 1 | Check against ≥ 3000 common passwords | ✅ | Django `CommonPasswordValidator` (about 20,000 entries): `test_accounts.py`, `test_auth_flows.py::test_weak_passwords_rejected_on_change` |
| V6.2.5 | 1 | No composition rules | ✅ | `NumericPasswordValidator` removed: `test_accounts.py::test_password_policy_has_no_composition_rules_and_allows_long_passphrases` |
| V6.2.6 | 1 | Password fields use `type=password` | ✅ | `test_auth_flows.py::test_password_inputs_are_masked` |
| V6.2.7 | 1 | Paste and password managers permitted | 🟢 | No script on auth pages; standard `autocomplete` attributes |
| V6.2.8 | 1 | Password verified exactly as received | ✅ | Framework; `test_auth_flows.py::test_long_passphrases_work_end_to_end` (spaces preserved) |
| V6.2.9 | 2 | Passwords of ≥ 64 characters permitted | ✅ | `test_auth_flows.py::test_long_passphrases_work_end_to_end`, `test_accounts.py` |
| V6.2.10 | 2 | No periodic rotation | 🟢 | No expiry configured (by design) |
| V6.2.11 | 2 | Context word list enforced | ✅ | `test_accounts.py::test_password_policy_rejects_context_words` |
| V6.2.12 | 2 | Check against breached passwords | 🟡 | Built and tested (`test_breached.py`: breached, clean, service failure, lookup cap, change and sign-up paths) but **off by default** pending D11 (ADR-020). Not active until enabled |
| V6.3.1 | 1 | Credential-stuffing and brute-force controls | ✅ | `test_rate_limits.py` (per-IP, per-account, spoofed XFF, fail-closed) |
| V6.3.2 | 1 | No default accounts | ✅ | No seeded users; `createsuperuser` disabled: `test_access_views.py::test_createsuperuser_is_disabled` |
| V6.3.3 | 2 | MFA required | 🟡 | **Mandatory for Staff and Administrator** (privileges withheld without TOTP plus MFA in session): `test_mfa.py::test_privileged_user_without_authenticator_gets_no_privileges`, `::test_password_alone_does_not_complete_privileged_sign_in`, `::test_no_alternate_route_bypasses_mfa`. Optional for founders, mentors, partners and reviewers (D16). L2 asks for MFA for all users |
| V6.3.4 | 2 | No undocumented pathways; consistent strength | ✅ | Admin login redirects to allauth: `test_access_views.py::test_admin_site_requires_administrator_role` |
| V6.3.5 | 3 | Notify on suspicious authentication attempts | 🟡 | Detection and throttled notifications: `test_detection.py`. Emails only once a provider is approved (D4/D15); events always audited |
| V6.3.6 | 3 | Email not used as an authentication factor | 🟢 | Login-by-code disabled; email used only for verification and recovery |
| V6.3.7 | 3 | Notify after authentication-detail changes | 🟡 | Password change notification: `test_auth_flows.py::test_user_is_notified_by_email_after_password_change`; email-change notification enabled (`ACCOUNT_EMAIL_NOTIFICATIONS`) but untested |
| V6.3.8 | 3 | No user enumeration (messages, codes, timing) | 🟡 | Responses: `test_auth_flows.py::test_login_failure_does_not_reveal_whether_account_exists`, `::test_password_reset_does_not_reveal_whether_account_exists`, `::test_signup_does_not_reveal_existing_accounts`, `test_rate_limits.py::test_unknown_accounts_are_limited_identically`. Timing relies on allauth's dummy hash; not measured |
| V6.4.1 | 1 | Activation codes random, short-lived, single use | 🟡 | Reset links: `test_auth_flows.py::test_password_reset_token_is_single_use`, `::test_password_reset_token_expires_after_one_hour`. Email confirmation expiry (1 day) configured, not tested |
| V6.4.2 | 1 | No hints or secret questions | 🟢 | None exist |
| V6.4.3 | 2 | Reset does not bypass MFA | ✅ | Reset never signs in; next sign-in needs the second factor: `test_mfa.py::test_password_reset_does_not_bypass_mfa` |
| V6.4.4 | 2 | Identity proofing when an MFA factor is lost | 🟡 | Administrator reset requires a recorded identity-check reason and is audited (`test_mfa.py::test_admin_resets_staff_mfa_with_reason`, `::test_mfa_reset_requires_a_reason`); the proofing itself is a documented manual procedure (OPERATIONS §9) |
| V6.4.6 | 3 | Admin can initiate reset without choosing password | ⛔ | Not implemented (admins cannot set passwords anywhere) |
| V6.5.1 | 2 | Lookup secrets / TOTP usable once | ✅ | Recovery codes: `test_mfa.py::test_recovery_code_signs_in_once_only`, `::test_recovery_code_consumption_is_atomic` (cross-connection concurrency: PostgreSQL CI follow-up, OPERATIONS §12). TOTP: `::test_totp_code_cannot_be_replayed` |
| V6.5.2 | 2 | Low-entropy lookup secrets hashed with a password hash | ✅ | Codes are 120 bits (≥ 112, so the rule does not demand a password hash) and stored as SHA-256 only: `test_mfa.py::test_recovery_codes_shown_once_and_stored_hashed` |
| V6.5.3 | 2 | Lookup secrets and TOTP seeds from a CSPRNG | 🟢 | `secrets.choice` (`apps/accounts/mfa.py`); allauth uses `secrets.token_bytes` for TOTP seeds. Seeds are now **encrypted at rest** (ADR-022; `test_secret_box.py::test_allauth_activation_stores_only_ciphertext`) |
| V6.5.4 | 2 | Lookup secrets ≥ 20 bits | ✅ | 120 bits (24 × base32) |
| V6.5.5 | 2 | TOTP lifetime defined | 🟢 | 30 s step, tolerance 0 (`test_settings.py::test_mfa_settings_are_secure`) |
| V6.5.6 | 3 | Authentication factors revocable | ✅ | Users remove TOTP (non-privileged, with step-up); administrators reset: `test_mfa.py::test_founder_can_enrol_and_then_disable_mfa_with_step_up`, `::test_admin_resets_staff_mfa_with_reason` |
| V6.5.8 | 3 | TOTP checked against a trusted time source | 🟢 | Server clock only; host NTP is an operational requirement |
| V6.6.x | 2–3 | Out-of-band / SMS / push factors | ➖ | Not offered |
| V6.7.x, V6.8.x | 2–3 | Cryptographic authenticators / IdP federation | ➖ | Not used |

## V7 Session management

| ID | L | Requirement (short) | Status | Evidence / gap |
|---|---|---|---|---|
| V7.1.1 | 2 | Inactivity and absolute timeouts documented and justified | ✅ | ADR-019 (30 min / 15 min privileged idle; 12 h absolute); `test_settings.py::test_new_features_default_to_safe_values` |
| V7.1.2 | 2 | Concurrent-session policy documented | 🟢 | ARCHITECTURE §3a: unlimited; password change ends others |
| V7.2.1 | 1 | Session verification on trusted backend | 🟢 | Server-side DB sessions |
| V7.2.3 | 1 | Reference tokens are CSPRNG, ≥ 128 bits | 🟢 | Django session keys (32 chars from a 36-char alphabet, `secrets`) |
| V7.2.4 | 1 | New token on authentication, old terminated | 🟡 | Login: `test_auth_flows.py::test_login_succeeds_and_rotates_session_key`. Rotation on reauthentication not verified |
| V7.3.1 | 2 | Inactivity timeout | ✅ | Server-side: `test_sessions.py::test_idle_session_is_ended_on_the_server`, `::test_privileged_sessions_have_a_shorter_idle_window`, `::test_idle_expiry_on_post_performs_no_action` |
| V7.3.2 | 2 | Absolute maximum lifetime | ✅ | Enforced from sign-in despite activity renewal: `test_sessions.py::test_absolute_lifetime_ends_active_sessions` |
| V7.4.1 | 1 | Logout invalidates the session | ✅ | `test_auth_flows.py::test_logout_requires_post` |
| V7.4.2 | 1 | Disabling an account ends its sessions | ✅ | `test_auth_flows.py::test_suspension_ends_existing_sessions`, `test_access_views.py::test_admin_suspension_ends_target_sessions` |
| V7.4.3 | 2 | Option to end other sessions after credential change | ✅ | Automatic on password change: `test_auth_flows.py::test_password_change_invalidates_other_sessions` |
| V7.4.4 | 2 | Visible logout on authenticated pages | ✅ | `test_auth_flows.py::test_every_signed_in_page_offers_sign_out` |
| V7.4.5 | 2 | Admins can end sessions for a user or all users | 🟡 | Per user, including untracked sessions: `test_sessions.py::test_admin_ends_all_sessions_of_a_user`. All users at once: only by rotating `DJANGO_SECRET_KEY` (OPERATIONS §10). Expired and dead sessions purged by `purge_sessions` (`test_purge_sessions.py`); **not scheduled** (D17) |
| V7.5.1 | 2 | Re-authentication before changing auth attributes | ✅ | Email: `test_auth_flows.py::test_email_change_requires_recent_reauthentication`; password change needs current password |
| V7.5.2 | 2 | Users can view and end their sessions | ✅ | `test_sessions.py::test_sign_in_is_tracked_and_listed_without_raw_keys`, `::test_user_ends_one_other_session`, `::test_end_other_sessions_includes_untracked_ones`, `::test_session_actions_need_fresh_mfa_for_mfa_users` |
| V7.5.3 | 3 | Extra authentication for highly sensitive operations | ✅ | Fresh second factor (≤ 5 min) for privileged actions: `test_mfa.py::test_privileged_actions_need_a_recent_second_factor`, `::test_generating_codes_requires_fresh_mfa` |
| V7.6.2 | 2 | Sessions only created by explicit user action | 🟢 | `ACCOUNT_LOGIN_ON_EMAIL_CONFIRMATION` and `ACCOUNT_LOGIN_ON_PASSWORD_RESET` are False (`test_settings.py`) |
| V7.1.3, V7.6.1 | 2 | Federated session coordination | ➖ | No SSO/IdP |

## V8 Authorization

| ID | L | Requirement (short) | Status | Evidence / gap |
|---|---|---|---|---|
| V8.1.1 | 1 | Function- and data-level rules documented | ✅ | ARCHITECTURE §3a "Authorisation"; ADR-013 |
| V8.1.2 | 2 | Field-level rules documented | 🟢 | ARCHITECTURE §3a item 4 |
| V8.2.1 | 1 | Function-level access needs explicit permission | ✅ | `test_access_views.py::test_non_staff_roles_get_403_on_every_staff_route`, `::test_staff_can_view_people_but_not_change_privileges_or_read_audit`; `test_access_roles.py::test_each_role_receives_exactly_its_intended_permissions` |
| V8.2.2 | 1 | Data-specific access (IDOR/BOLA) | ✅ | `test_access_views.py::test_admin_cannot_change_own_roles_via_tampered_identifier`, `::test_user_cannot_remove_or_take_over_another_users_email`, `::test_unknown_identifiers_return_404_not_500`. Venture data: Phase 3 |
| V8.2.3 | 2 | Field-level access (BOPLA) | ✅ | `test_access_views.py::test_profile_ignores_privileged_and_identity_fields`, `::test_admin_cannot_edit_privilege_fields_or_delete_users` |
| V8.3.1 | 1 | Enforced at a trusted service layer | ✅ | Server-side decorators, policies and services; services re-check (`test_access_roles.py`) |
| V8.3.2 | 3 | Authorisation changes apply immediately | ✅ | Next request reloads roles and status: `test_auth_flows.py::test_suspension_ends_existing_sessions` |
| V8.4.1 | 2 | Cross-tenant controls | 🟡 | Pattern defined (ARCHITECTURE §3a); ventures not built yet |
| V8.4.2 | 3 | Layered security for admin interfaces | 🟡 | Role-gated site, allauth login, **mandatory MFA and step-up**, shorter idle timeout, audit; no device posture checks |

## V16 Security logging and error handling

| ID | L | Requirement (short) | Status | Evidence / gap |
|---|---|---|---|---|
| V16.1.1 | 2 | Logging inventory | 🟢 | OPERATIONS §8 |
| V16.2.1 | 2 | When/where/who/what metadata | ✅ | `test_audit.py::test_successful_login_records_actor_and_request_id`, `::test_failed_login_audit_stores_hash_not_email_or_password` |
| V16.2.2 | 2 | UTC or explicit offset timestamps | 🟢 | `USE_TZ`; JSON logs emit UTC ISO-8601 |
| V16.2.4 | 2 | Common, parseable format | ✅ | JSON: `test_logging.py` |
| V16.2.5 | 2 | Sensitive data logged per protection level | ✅ | `test_logging.py`; `test_audit.py::test_no_secret_reaches_the_audit_table_during_full_flows` |
| V16.3.1 | 2 | All authentication operations logged | ✅ | Login success and failure, logout, reset, change, verification: `test_audit.py`, `test_auth_flows.py` |
| V16.3.2 | 2 | Failed authorisation logged | ✅ | `ACCESS_DENIED`, `ROLE_CHANGE_DENIED`: `test_access_views.py`, `test_access_roles.py::test_denied_attempts_survive_as_audit_records` |
| V16.3.3 | 2 | Security events and bypass attempts logged | ✅ | Rate-limit hits, blocked sign-ups: `test_rate_limits.py`, `test_auth_flows.py::test_signup_post_is_refused_and_audited_when_closed` |
| V16.3.4 | 2 | Security control failures logged | ✅ | Store outage: `test_rate_limits.py::test_auth_fails_closed_when_rate_limit_store_is_unavailable` |
| V16.4.1 | 2 | Log-injection-safe encoding | ✅ | JSON encoding; request-ID validation: `test_security_headers.py::test_unsafe_upstream_request_id_is_replaced` |
| V16.4.2 | 2 | Logs protected from access and modification | 🟡 | Append-only model and queryset (`test_audit.py`), PostgreSQL trigger (PostgreSQL-only test), admin-only reading. A DB owner can still alter rows (ADR-014) |
| V16.4.3 | 2 | Logs sent to a separate system | ⛔ | Requires hosting/log platform (D2) |
| V16.5.1 | 2 | Generic error messages | ✅ | `test_public.py::test_custom_404_is_safe`, `test_health.py`, `test_rate_limits.py::test_rate_limited_page_is_generic_and_audited` |
| V16.5.2 | 2 | Secure operation when external resources fail | ✅ | Redis outage → 503: `test_rate_limits.py` |
| V16.5.3 | 2 | Fail securely (no fail-open) | ✅ | Login refused without rate-limit check: `test_rate_limits.py::test_auth_fails_closed_when_rate_limit_store_is_unavailable`; undecryptable authenticator secret never authenticates: `test_secret_box.py::test_unreadable_stored_secret_fails_closed_and_is_audited`; email-disabled mode refuses instead of dropping: `test_email_disabled.py` |

## Other chapters (controls touched so far)

| ID | L | Requirement (short) | Status | Evidence / gap |
|---|---|---|---|---|
| V1.2.1 | 1 | Context-relevant output encoding | 🟢 | Django auto-escaping; icon allowlist |
| V1.2.4 | 1 | Parameterised queries / ORM | 🟢 | ORM only; ruff `S608` |
| V2.4.1 | 2 | Anti-automation on functions | 🟡 | Authentication endpoints: `test_rate_limits.py`. Other functions: as they are built |
| V3.3.1 | 1 | Cookies `Secure` with `__Host-`/`__Secure-` prefix | ✅ | `test_settings.py::test_valid_production_config_loads_with_secure_defaults` |
| V3.3.2 | 2 | Appropriate `SameSite` | ✅ | `test_settings.py::test_session_and_csrf_cookies_are_http_only` |
| V3.3.3 | 2 | `__Host-` prefix unless shared | ✅ | Session and CSRF cookies prefixed in prod; messages stored in session so no other cookie: `test_auth_flows.py::test_only_session_and_csrf_cookies_are_set` |
| V3.3.4 | 2 | `HttpOnly` for script-inaccessible cookies | ✅ | `test_settings.py::test_session_and_csrf_cookies_are_http_only` |
| V3.4.1 | 1 | HSTS ≥ 1 year | ✅ | `test_settings.py` (preload deferred, ADR-008) |
| V3.4.3 | 2 | Restrictive CSP | ✅ | `test_security_headers.py::test_strict_content_security_policy`; every page renders CSP-safe: `test_csp_pages.py` |
| V3.4.4 | 2 | `nosniff` on all responses | ✅ | `test_security_headers.py::test_standard_security_headers` |
| V3.4.5 | 2 | Referrer policy | ✅ | Same test |
| V3.4.6 | 2 | `frame-ancestors` on every response | ✅ | Same test |
| V3.4.7 | 3 | CSP violation reporting | ⛔ | Needs a report endpoint/collector |
| V3.5.3 | 1 | Sensitive functions use non-safe methods | ✅ | Logout POST-only: `test_auth_flows.py::test_logout_requires_post`; staff actions `require_POST` |
| V3.7.2 | 2 | Redirects only to allowlisted destinations | ✅ | `test_auth_flows.py::test_login_ignores_unsafe_redirects` |
| V11.4.2 | 2 | Approved password hashing (Argon2id) | ✅ | `test_settings.py::test_argon2_is_primary_hasher_outside_tests` |
| V13.2.3 | 2 | No default service credentials | 🟢 | All service credentials from environment; production fails without them |
| V13.3.1 | 2 | Secrets management solution | ⛔ | Platform secret manager pending (D2). Secrets, including `IMPACTX_MFA_ENCRYPTION_KEYS`, come from env only today; procedures in OPERATIONS §14 |
| V11.1.1 | 2 | Documented key-management policy and lifecycle | 🟡 | Generation, storage, rotation, backup, retirement and loss procedures in OPERATIONS §14 (ADR-022). Not formally mapped to NIST SP 800-57 |
| V11.2.2 | 2 | Crypto agility | 🟡 | Versioned ciphertext prefix `ix1:` and `MultiFernet` key lists allow re-keying (`encrypt_mfa_secrets --rotate`); changing algorithm needs a new prefix and migration |
| V11.3.3 | 2 | Encrypted data protected against modification (authenticated encryption) | ✅ | Fernet (AES-CBC + HMAC-SHA256) for TOTP secrets: `test_secret_box.py::test_tampered_ciphertext_is_rejected`, `::test_wrong_key_cannot_decrypt` |
| V11.3.5 | 3 | Encrypt-then-MAC when combining cipher and MAC | 🟢 | Fernet specification is encrypt-then-MAC (library property, not separately tested) |
| V11.1.2 | 2 | Cryptographic inventory | ⛔ | Not maintained as a document yet (Argon2id, SHA-256 recovery codes, HMAC handles, Fernet, TLS) |
| V13.4.2 | 2 | Debug disabled in production | ✅ | `test_settings.py::test_production_refuses_unsafe_configuration` (DJANGO_DEBUG case) |
| V14.2.1 | 1 | No sensitive data in URLs | 🟡 | Credentials only in POST bodies. Reset and confirmation keys necessarily arrive in emailed URLs; allauth moves the reset key out of the URL into the session on first use |
| V14.3.1 | 1 | Client data cleared on logout | ✅ | `Clear-Site-Data`: `test_auth_flows.py::test_logout_clears_site_data` |
| V14.3.2 | 2 | `Cache-Control: no-store` for sensitive pages | ✅ | `test_security_headers.py::test_authenticated_responses_are_not_cached` |
| V15.3.1 | 1 | Return only required fields | 🟡 | Directory query limits columns (`.only(...)`); no API yet |
| V15.3.3 | 2 | Mass-assignment countermeasures | ✅ | See V8.2.3 |
| V15.3.4 | 2 | Original client IP from trusted fields only | ✅ | Count 0 ignores X-Forwarded-For; count N uses the N-th address from the right; inconsistent settings flagged by deploy checks: `test_proxy.py`, `test_rate_limits.py::test_spoofed_forwarded_for_header_does_not_evade_ip_limit`. Correct count for the platform undecided (D13) |

Phase 1 controls not repeated above (health endpoints, AI gateway, landing-page content
rules, deploy checks) remain as tested in Phase 1; see the test files.
