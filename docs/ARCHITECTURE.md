# ImpactX architecture

Status: Phase 1 baseline, 2026-10-10. Decisions are recorded in [DECISIONS.md](DECISIONS.md).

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
| Cache / rate limits | Redis (required in production) | Shared counters across workers |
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
  accounts/             identity: custom User (email login, UUID public_id). Phase 2: auth flows,
                        MFA, roles and memberships
  public/               public marketing pages; no personal-data collection in Phase 1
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

## 4. Request and data flow

```
Browser ──HTTPS──▶ TLS proxy / LB ──▶ Gunicorn ──▶ Django middleware chain ──▶ view ──▶ service ──▶ ORM ──▶ PostgreSQL
                                                    │
                                                    ├ RequestID (correlation, log-injection-safe)
                                                    ├ SecurityMiddleware (HSTS, SSL redirect, nosniff, COOP, referrer)
                                                    ├ WhiteNoise (hashed static files)
                                                    ├ CSP (strict, per-request nonce available)
                                                    ├ SecurityHeaders (Permissions-Policy, CORP, no-store when signed in)
                                                    ├ Sessions → CSRF → Authentication → Messages → X-Frame-Options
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
