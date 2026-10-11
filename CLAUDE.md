# ImpactX — project instructions

ImpactX is an evidence-first venture-building platform for young Nigerian founders
(BYU-Pathway students in Nigeria first). Founders progress Open → Validate → Build →
Launch → Fund → Grow on one of three tracks: Venture, Business, Social. This is a
long-lived product handling private founder data. Treat every change accordingly.

Read before significant work: `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`,
`docs/DECISIONS.md`, `docs/ROADMAP.md`.

## Stack

- Python 3.12, Django 6.1 (modular monolith), django-allauth 65.x (`account` only), PostgreSQL (staging/prod/CI), SQLite (local only), Redis over TLS (prod rate limits)
- Server-rendered templates + hand-built CSS design system (`static/css/design-system.css`); no Node toolchain
- uv for dependencies (`uv.lock` is committed and authoritative)
- pytest + pytest-django, ruff (incl. bandit `S` rules), mypy strict + django-stubs, pip-audit

## Commands

```
uv sync --all-extras                 # install
uv run python manage.py migrate      # local DB
uv run python manage.py runserver    # http://127.0.0.1:8000
uv run pytest                        # tests
uv run ruff check . && uv run ruff format --check .
uv run mypy .
```

Run tests, ruff and mypy after every meaningful change. CI must stay green.

## Module boundaries

`apps/core` (cross-cutting: middleware, logging, health, errors, UI tags) ·
`apps/accounts` (identity, allauth adapter, self-service) · `apps/access` (roles,
permissions, object policies, privilege services, staff console) · `apps/audit`
(append-only audit trail) · `apps/public` (marketing site) · `apps/ai` (the only place
model providers are called). New domains get their own app under `apps/`. Modules talk
through service functions, not by reaching into each other's models.

## Authorisation patterns (mandatory)

- Global permission: `@permission_required(Perm.X)` from `apps.access.decorators`.
- Single object: `get_object_for(request, queryset, action, public_id=...)` (404 on deny)
  plus a registered object policy (`@register_object_policy(Model)`).
- Lists: an ownership-scoped `for_user(user)` queryset.
- Roles and account status change **only** through `apps.access.services`; never write
  `RoleAssignment`, `is_staff`, `is_superuser` or `is_active` elsewhere.
- New permissions go in `apps/access/roles.py` together with an update to
  `tests/test_access_roles.py::EXPECTED`.
- Security-relevant events: `apps.audit.services.record(...)`, with no secrets, raw
  emails or form bodies in metadata.
- allauth rate limits: at most one rate per source (`ip`/`key`/`user`) per action.
- Privileged permissions require MFA in the session (`apps.access.policy`). Never add a
  bypass, a "trust this browser" option, or a per-view exemption.
- Sensitive POST views: `@fresh_authentication_required(next_url)` (MFA ≤ 5 min for MFA
  users). Never show or log TOTP secrets, one-time codes, recovery codes or session keys.

## Non-negotiable security rules

1. **Authorize on the server, per object.** Every view/service touching private data
   checks the requesting user's permission on *that object*. Never trust IDs, roles,
   owner fields, prices or statuses from the client. Query through ownership-scoped
   querysets (e.g. `Venture.objects.for_user(user)`), never bare `.get(pk=...)`.
2. **Expose `public_id` (UUID), never integer PKs**, in URLs and APIs.
3. **No secrets in code, fixtures, logs, tests or docs.** Config comes from env vars;
   `.env.example` holds placeholders only. Never log passwords, tokens, cookies,
   session IDs, API keys, request bodies or unnecessary personal data.
4. **Keep the CSP strict.** No inline `<script>`/`<style>`/`style=`/`on*=` attributes, no
   CDNs. If inline code is unavoidable, use `{{ csp_nonce }}`. Never add `'unsafe-inline'`
   or `'unsafe-eval'`.
5. **Use the ORM / parameterized queries.** No string-built SQL. No `mark_safe` on
   anything derived from user input; no `|safe` on user content.
6. **All AI calls go through `apps.ai.gateway.AIGateway`** with a server-built `AIScope`.
   Retrieved/user content is untrusted context. AI never executes consequential actions
   (funding, eligibility, progression, verification, account changes) — those are human
   decisions. No live provider without a recorded data-processing review in DECISIONS.md.
7. **Private by default.** Evidence and reports are private; public Founder Journals
   require explicit, revocable consent. Collect only data with a documented purpose.
8. **Uploads** (when built): validate type/size/content, store outside web root in private
   object storage, serve via authorization check + short-lived signed URLs.
9. **Fail closed.** Production settings must raise on missing/unsafe config. Don't add
   defaults for secrets.
10. **Audit** sensitive admin and data-access operations via `apps.audit.services.record`.

Never disable a security control, weaken a test, or suppress a warning to get green
without recording the reason and the alternative control in `docs/DECISIONS.md`.

## Content rules (public site and product copy)

No fabricated statistics, testimonials, partner logos or founder stories. Never imply
funding is guaranteed — it is always subject to eligibility, human review and
availability. Label illustrative UI as illustrative. Use British English.

## Design rules

Use design tokens from `design-system.css` — no hard-coded colours/spacing in new CSS.
Mobile-first, WCAG 2.2 AA contrast, visible focus states, keyboard-operable, respects
`prefers-reduced-motion` and dark mode. Every data view needs empty, loading, error and
permission-denied states. Icons via `{% icon "name" %}` (`apps/core/templatetags/ui.py`).

## Testing rules

Synthetic data only (`@example.test` addresses, obviously fake names). Every new
private resource needs authorization tests proving another user gets 404/403. Security
regressions get a test before the fix. Never claim a check passed without running it.

## Git

Do not push, force-push, rewrite history or commit without explicit instruction.
