# ImpactX

An evidence-first venture-building platform for young Nigerian founders, starting
with BYU-Pathway students in Nigeria.

> **Status:** Phase 1 (secure foundation). The public landing page, design system,
> security baseline, health checks and AI integration interfaces exist. Registration,
> founder workspaces and AI features do not yet exist. See [docs/ROADMAP.md](docs/ROADMAP.md).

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

To create a local admin account (synthetic credentials only):

```bash
uv run python manage.py createsuperuser
```

The admin lives at `/admin/` locally; production requires a non-default path.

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
