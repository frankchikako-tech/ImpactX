# ImpactX

An evidence-first venture-building platform for young Nigerian founders, starting
with BYU-Pathway students in Nigeria.

> **Status:** Phase 2b (privileged-account hardening). Working: landing page, sign-in,
> email verification, password reset and change, roles and permissions, mandatory
> two-step verification for staff and administrators, session management, idle timeout,
> staff console and audit log. **Public registration is closed by default.** Venture
> workspaces and AI features do not exist yet. Not deployed; not production-ready. See
> [docs/ROADMAP.md](docs/ROADMAP.md).

## Local setup

Prerequisites: [uv](https://docs.astral.sh/uv/) 0.12+ and Python 3.12 (uv can install
it with `uv python install 3.12`). Node, Docker and PostgreSQL are **not** required for
local development.

```bash
uv sync --all-extras                    # create .venv and install locked dependencies
uv run python manage.py migrate         # create the local SQLite database
uv run python manage.py runserver       # open http://127.0.0.1:8000
```

Optional: `cp .env.example .env` and adjust values. Local development works with no
environment variables; `config.settings.development` is the default for `manage.py`.

> **OneDrive / synced folders:** keeping `.venv` inside a synced folder can make
> commands very slow while files sync. Either exclude `.venv` from sync or set
> `UV_PROJECT_ENVIRONMENT` to a path outside the synced folder.

To create a local administrator (synthetic credentials only; the password is prompted,
never passed as an argument):

```bash
uv run python manage.py bootstrap_administrator --email admin@example.test
```

`createsuperuser` is intentionally disabled: superusers would bypass role-based access
control. Other roles are granted by an administrator in the staff console.

Staff and administrators must set up an authenticator app (Account → Security) and enter
a code in each session before staff tools unlock. Break-glass reset of a user's two-step
verification (after verifying their identity):
`uv run python manage.py reset_mfa --email <address> --reason "<how identity was verified>"`.
See [docs/OPERATIONS.md](docs/OPERATIONS.md) §9.

Operator commands: `manage.py purge_sessions [--dry-run]` (session hygiene; not
scheduled yet) and `manage.py encrypt_mfa_secrets [--check|--rotate]` (authenticator
secret encryption; production needs `IMPACTX_MFA_ENCRYPTION_KEYS`, see OPERATIONS §14).
Production also needs explicit email settings or `IMPACTX_EMAIL_DISABLED=true` (§15).

| Path | What |
|---|---|
| `/account/login/` | Sign in (email + password; verified email required) |
| `/account/signup/` | Registration: closed unless `IMPACTX_SIGNUP_ENABLED=true` |
| `/account/` | Your account (overview, profile, email, password) |
| `/account/security/` | Two-step verification, recovery codes |
| `/account/sessions/` | Where you're signed in; sign out of sessions |
| `/staff/` | Staff console (staff: people directory; administrators: roles, suspension, audit log) |
| `/admin/` | Django admin, administrators only; production requires a non-default path |

Locally, emails (verification, reset) print to the console instead of being sent.

## Quality checks

```bash
uv run pytest                              # test suite
uv run ruff check . && uv run ruff format --check .
uv run mypy .                              # strict type checking
uv export --locked --all-extras --no-dev --format requirements-txt > req.txt \
  && uv run pip-audit --strict -r req.txt --disable-pip   # known-vulnerability scan
```

CI (`.github/workflows/ci.yml`) runs all of these plus PostgreSQL-backed tests,
a migrations check and `manage.py check --deploy` against production settings.

## Health endpoints

- `GET /health/live` — process is up (no dependencies touched)
- `GET /health/ready` — database reachable; returns 503 otherwise

## Documentation

| Document | Purpose |
|---|---|
| [CLAUDE.md](CLAUDE.md) | Persistent engineering and security rules |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Stack, modules, data flows, deployment |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Assets, trust boundaries, threats, mitigations |
| [docs/SECURITY.md](docs/SECURITY.md) | Security requirements and vulnerability process |
| [docs/ASVS_CHECKLIST.md](docs/ASVS_CHECKLIST.md) | OWASP ASVS 5.0.0 verification status |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Backups, restore, incident response |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Architecture decision records |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Phased delivery plan |

## Licences

Fonts are self-hosted under the SIL Open Font License: Inter and Source Serif 4
(`static/fonts/OFL-*.txt`).
