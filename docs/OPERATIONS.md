# Operations: backups, recovery, monitoring and incidents

Status: **policy defined, not yet operational.** ImpactX is not deployed. This document
sets the requirements the hosting choice (D2 in DECISIONS.md) must meet, and the
procedures to adopt at first deployment.

## 1. Backup policy

| Item | Requirement |
|---|---|
| Database | Managed PostgreSQL with automated daily snapshots **and** point-in-time recovery (WAL), retained for at least 14 days |
| Off-platform copy | Weekly encrypted logical dump (`pg_dump -Fc`) to separate storage under a different account or credentials; retained 90 days |
| Object storage (P3+) | Versioning enabled; deletion protection; replicated copy; lifecycle rules matching retention |
| Encryption | At rest (provider-managed keys minimum) and in transit; backup credentials separate from app credentials |
| Access | Restore rights limited to two named engineers; every restore logged |
| Targets | RPO ≤ 24 h (≤ 5 min with PITR) · RTO ≤ 4 h |

Backups contain all personal data. They are covered by the same retention and deletion
rules: deleted accounts disappear from backups once the backup retention window passes,
and this is stated in the privacy notice.

## 2. Restore procedure (to rehearse quarterly)

1. Declare which point in time to restore to and why; record it in the incident log.
2. Restore into a **new** database instance; never overwrite production in place.
3. Run `uv run python manage.py migrate --check` and the smoke tests against it.
4. Verify row counts and spot-check recent records against expectations.
5. Point a staging app at it, verify `/health/ready`, then switch production during a
   maintenance window.
6. Keep the old instance read-only for 7 days before deleting it.
7. Record the actual RTO and RPO achieved and any problems; update this document.

## 3. Data retention (draft, pending legal review D6)

| Data | Retention |
|---|---|
| Account and profile | While the account is active; deleted 30 days after a confirmed deletion request |
| Private venture data and evidence | While the account is active, or as agreed in programme terms; exportable by the founder |
| Public journal entries | Until the founder withdraws consent (removal within 7 days, including caches) |
| Review and funding decision records | Duration of the programme plus a period defined by legal and finance requirements |
| Security and audit logs | 12 months (audit trail possibly longer, to be agreed) |
| Application logs | 30 days |
| AI prompts and outputs | Not retained by the provider (contract requirement); internal usage metadata only, 12 months |

## 4. Monitoring (at deployment)

- Uptime checks on `/health/live` and `/health/ready`.
- Alerts on 5xx rate, latency, `django.security` events (DisallowedHost, CSRF failures,
  SuspiciousOperation), and failed-login spikes (P2).
- Logs ship as JSON to a log store with restricted access. Logs must never contain
  secrets (enforced by the redaction filter and code review).
- Error tracking, if added, must scrub request bodies, cookies and headers before sending,
  and needs an ADR because it is another data processor.

## 5. Incident response

**Roles:** incident lead · technical lead · communications lead (may be one person
early on).

1. **Detect and triage:** confirm, assign severity (see SECURITY.md), open an incident log
   with timestamps.
2. **Contain:** revoke sessions, rotate affected secrets (`DJANGO_SECRET_KEY` rotation
   invalidates all sessions), disable affected features, block abusive sources.
3. **Preserve evidence:** snapshot logs and affected data before making changes.
4. **Eradicate and recover:** fix with a regression test, deploy, restore from backup if
   integrity is in doubt.
5. **Notify:** where personal data is affected, assess obligations under the Nigeria Data
   Protection Act 2023 (notification to the NDPC within 72 hours where required, and to
   affected individuals where there is high risk). Legal guidance is required (D6). Be
   honest with affected founders.
6. **Learn:** blameless review within 10 days; update the threat model, tests and runbooks.

## 6. Destructive operations

- Production database consoles are read-only by default; write access is break-glass,
  with a stated reason and audit.
- Destructive migrations use expand/contract across two releases and require a fresh
  backup first.
- Never run `flush`, `DROP` or bulk deletes against production from a laptop.
- `flush` cannot work on PostgreSQL anyway: the audit table rejects TRUNCATE (ADR-014).

## 7. Redis (rate-limit store)

**Role.** Holds authentication rate-limit counters (and later, other cache data). It is a
security dependency: if it is down, login, sign-up and password reset return 503 by
design (ADR-015).

**Configuration (production).**

| Setting | Requirement |
|---|---|
| `REDIS_URL` | Required. `rediss://` (TLS) with an authenticated user/password. Plaintext only with `REDIS_ALLOW_PLAINTEXT=true` on a private network, recorded in DECISIONS.md |
| Network | Reachable only from the application network; never exposed publicly |
| Auth | Dedicated ACL user with only the commands Django's cache needs (no `FLUSHALL`, `CONFIG` or `KEYS` for the app user) |
| Timeouts | 2 s connect and 2 s socket timeout (set in `production.py`) so outages fail fast |
| Persistence | Not required: counters are short-lived. Losing them on restart briefly resets limits (accepted) |
| Memory policy | `volatile-lru` or `allkeys-lru` with headroom; every rate-limit key has a TTL |
| Proxy hops | Set `ALLAUTH_TRUSTED_PROXY_COUNT` to the exact number of proxies we control (D13); otherwise leave 0 |

**Monitoring and alerts.**

- Alert on any `system.store_unavailable` audit event or `impactx.security` ERROR log
  ("Shared store unavailable").
- Alert on a sustained 503 rate on `/account/*`.
- Track Redis availability, latency, memory use and evictions on the provider dashboard.
- Alert on spikes in `auth.rate_limited` and `auth.login_failed` events (possible attack).

**Recovery.**

1. Confirm the outage on the provider status page and dashboards.
2. Do **not** switch the cache to local memory or disable rate limits to restore login.
   That would silently remove brute-force protection across workers.
3. Fail over to the provider's replica or restart the instance; verify with
   `uv run python manage.py shell -c "from django.core.cache import cache; cache.set('hc', 1, 5); print(cache.get('hc'))"`.
4. Confirm that a test login returns to normal and that 503s stop.
5. Record the incident and its duration.

## 8. Logging inventory

| Source | Content | Format | Destination | Access |
|---|---|---|---|---|
| Application logs (`impactx.*`, `django.*`) | Requests, errors, security events; secrets redacted | JSON lines to stdout (UTC timestamps, request ID) | Platform log collector, then a separate log store (D2) | Engineers on call |
| `impactx.audit` logger | Mirror of every audit event (type, outcome, actor, target) | JSON lines | Same as above; the off-database copy of the audit trail | Engineers; security lead |
| `AuditEvent` table | Durable security audit trail (ADR-014) | PostgreSQL rows, append-only | Primary database (backed up with it) | Administrators via `/staff/audit/` (each view audited) |
| `django.security` | CSRF failures, disallowed hosts, suspicious operations | JSON lines | Same as application logs | Engineers |
| Django admin `LogEntry` | Admin changes to user display names | DB rows | Primary database | Administrators |

Never log or audit passwords, reset or confirmation keys, session IDs, cookies, raw form
bodies or full email addresses of failed login attempts. The same applies to TOTP
secrets, one-time codes, recovery codes, and breached-password hashes or prefixes.

## 9. Privileged accounts: onboarding, MFA and recovery (ADR-018)

**First administrator (new environment).**
1. `uv run python manage.py bootstrap_administrator --email <address>` on the server
   (the password is prompted).
2. They sign in, open **Account → Security** and set up an authenticator app. Until they
   do, the account has no staff permissions; the dashboard explains why.
3. They confirm a code (the "Confirm a code" button), generate recovery codes, and store
   them offline. Staff tools then unlock for that session.

**Granting staff or administrator roles** (console, needs a fresh code): grant the role.
The person then enrols TOTP themselves. Nobody can enrol, or grant roles, on someone
else's behalf, and nobody can change their own roles.

**Existing privileged accounts after deploying Phase 2b.** No one is enrolled
automatically. Their roles remain, but staff tools stay locked until they enrol and use a
code. Before deploying: tell privileged users, and confirm at least two administrators
can enrol, so a console reset remains possible.

**Lost device.**
| Situation | Procedure |
|---|---|
| Has recovery codes | Sign in, enter a recovery code at the code prompt, then generate new codes and set up the new device. Using a code notifies the user and is audited. |
| No recovery codes; another administrator exists | The administrator verifies identity out of band (video call with ID, a known phone number, in person; never email alone), then uses **Reset two-step verification** on the person's console page and records how identity was checked. This removes the authenticator and codes, ends all of their sessions, and grants nothing. The person re-enrols. |
| The only administrator has lost both | Server operator runs `uv run python manage.py reset_mfa --email <address> --reason "<how identity was verified>"`, then the administrator signs in and re-enrols. Audited (`via: cli`). |

Never disable MFA enforcement or edit `RoleAssignment` rows to "help" someone back in.

## 10. Session revocation in incidents

| Event | Action | Effect |
|---|---|---|
| Suspected account compromise | Console: **End all of their sessions**; ask the user to change their password; consider an MFA reset | Every DB session for that user is deleted immediately |
| Compromised privileged account | Suspend (ends sessions), reset MFA, review the audit log for `access.*` and `mfa.*` events by that actor | Access removed; history preserved |
| Mass compromise or secret-key leak | Rotate `DJANGO_SECRET_KEY` (no fallback for the leaked key) | All sessions everywhere become invalid |
| User reports an unknown session | User: **Account → Sessions → Sign out** (needs a fresh code or password) | That session ends |

Alerts to watch (audit event types): `detect.repeated_mfa_failures` (password probably
known to someone else), `detect.repeated_failures`, `detect.new_source_login`,
`mfa.recovery_code_used`, `mfa.reset`, `access.privilege_withheld`, `notify.failed`.

## 11. Breached-password check (when enabled, D11)

`IMPACTX_BREACHED_PASSWORD_CHECK=hibp` allows outbound HTTPS to
`api.pwnedpasswords.com` (allowlist it at the egress proxy if one exists). Monitor
`auth.breach_check_unavailable`: a sustained rate means the service is unreachable and
the check is being skipped (fail open). Other password rules still apply.

## 12. CI follow-up: PostgreSQL behaviour is not yet proven

All local tests run on SQLite. A remote now exists and `9466071` was pushed (local
reflog), but **no CI result has been observed locally**: whether the `Tests (PostgreSQL)`
job ran or passed is unknown. These tests run only on PostgreSQL and are **skipped**
locally (a skip is not a pass):
- `tests/test_audit.py::test_database_rejects_raw_update_and_delete` (append-only trigger);
- `tests/test_concurrency_postgres.py` (Phase 2c): one recovery code redeemed from two
  independent connections, contended (row lock held) and simultaneous (barrier); plus a
  check that each worker has its own PostgreSQL backend.

Also exercised only on PostgreSQL in CI: migrations including the trigger, row locking in
`revoke_role`, and the detection JSON lookup (`metadata__identifier_hash`).
The `Tests (PostgreSQL)` job sets `IMPACTX_REQUIRE_POSTGRES=1`, so it **aborts** rather
than silently skipping if it is not really running on PostgreSQL, and runs `pytest -rs`,
so any skip is listed in the log. On that job the expected skip list is **empty**.

**Action:** open the GitHub Actions run for the commit containing these tests. Confirm the
`Tests (PostgreSQL)` job succeeded and that its log shows
`tests/test_audit.py::test_database_rejects_raw_update_and_delete` and all three
`tests/test_concurrency_postgres.py` tests ran (no `SKIPPED` lines). Record the run URL
and date in `docs/ASVS_CHECKLIST.md`. In the same run, check that the
`Dependency audit & deploy checks` job's two audit steps (runtime, and development
dependencies) both pass.

**Dependency-update pull requests.** Dependabot proposed `astral-sh/setup-uv` 10.2.0 →
10.3.0 (branch `dependabot/github_actions/astral-sh/setup-uv-10.3.0`, commit `136174c`,
based on `9466071`). 10.3.0 was published 2026-10-09, inside the 14-day cooldown
(ADR-005) until 2026-10-23. Before merging, confirm the pinned SHA matches the upstream
`v10.3.0` tag, and rebase onto the Phase 2c commit (both touch `ci.yml`). A CI run on that
branch does not verify Phase 2c: it lacks the Phase 2c tests.

## 13. Session maintenance (ADR-019)

`uv run python manage.py purge_sessions` removes expired sessions, stale tracking rows
and sessions that can no longer authenticate. `--dry-run` reports counts only. Safe to
run any number of times; it never ends an active session. Each run is audited
(`session.purged`). Sessions that exceeded the idle timeout but were never used again are
**not** removed until their absolute expiry (at most 12 h): the idle limit is enforced on
the next request, not by this command.

**Not scheduled yet (D17).** Once a platform exists, run it at least daily, for example
with a platform cron job (`0 3 * * *  manage.py purge_sessions`) or a scheduled worker task.
Alert if the command fails or if `session.purged` events stop appearing. Until then,
expired sessions accumulate and are removed only when someone runs the command.

## 14. Authenticator-secret encryption keys (ADR-022)

**Generate** (on a trusted machine; never paste keys into chat, tickets or the repo):
`uv run python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`

**Store** in the platform secret manager as `IMPACTX_MFA_ENCRYPTION_KEYS` (D2/D14), with
access limited to the deploy pipeline and two named operators.

**Back up** the keys **separately** from database backups (for example an offline
encrypted vault entry). A database backup restored without its keys leaves every
authenticator unusable.

**First deployment / existing data:** run migrations (`accounts.0003_encrypt_mfa_secrets`
encrypts any plaintext secrets), then `manage.py encrypt_mfa_secrets --check`. It must exit 0.
The migration runs in one transaction on PostgreSQL, so a crash rolls it back entirely.
It does **not** fail on rows it cannot decrypt (it counts and logs them), which is why
`--check` is a mandatory deploy gate.

**Mixed-version rollout caveat:** code from before Phase 2c cannot read `ix1:` values.
During a rolling deploy, any old instance still serving after the migration would fail
MFA verification for migrated users (and raise errors). Deploy with no overlap (stop old
instances before migrating, or migrate in a release step that completes before old
instances receive traffic), and expect brief MFA failures if overlap is unavoidable.

**Rotate** (yearly, or immediately if a key may be exposed):
1. Generate a new key and set `IMPACTX_MFA_ENCRYPTION_KEYS=<new>,<old>`; deploy.
2. `manage.py encrypt_mfa_secrets --rotate`, then `--check` (must exit 0).
3. Remove the old key: `IMPACTX_MFA_ENCRYPTION_KEYS=<new>`; deploy.
4. Keep the retired key in the offline vault until the oldest database backup encrypted
   under it has expired, then destroy it.

**Lost key or undecryptable secrets** (alert: `mfa.secret_unavailable` or a failing
`--check`): affected users cannot complete MFA (fail closed). Restore the key from the
vault if possible. Otherwise reset MFA for affected users (console or `reset_mfa`,
OPERATIONS §9) and have them re-enrol. Never "fix" this by disabling MFA enforcement.

## 15. Email configuration modes (ADR-023)

Production starts only with either a real provider (`EMAIL_HOST`, `DEFAULT_FROM_EMAIL`,
credentials) or `IMPACTX_EMAIL_DISABLED=true`. In disabled mode, password reset, email
changes (including verification resend) and signup return an audited 503
(`system.email_unavailable`) with a message asking users to contact the team, and
registration cannot be enabled. Security notifications that cannot be delivered are
recorded as `notify.skipped` (reason `email_disabled` or `channel_not_configured`), never
silently dropped. **There is then no password-recovery path at all**:
self-service reset needs email, and administrators deliberately cannot set passwords
(ASVS V6.4.6 is not implemented). A user who forgets their password stays locked out
until email is configured. MFA recovery (recovery codes, admin reset) still works.
Choose a provider (D4) before inviting users; treat disabled mode as suitable only for
an internal staff-only environment.
