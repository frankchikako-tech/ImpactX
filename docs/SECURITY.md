# Security policy

ImpactX will hold private data belonging to young founders and their customers. Security
is a product requirement, verified continuously, not a final checklist. No amount of
testing makes the platform "unhackable"; our aim is defence in depth, fast detection and
honest disclosure.

## 1. Reporting a vulnerability

> **Pending decision:** a monitored security contact (e.g. `security@<final-domain>`) and a
> `/.well-known/security.txt` (RFC 9116) will be published once the production domain
> exists. Until then, report privately to the project maintainers. Do not open a public
> issue.

Please include the affected URL or component, reproduction steps, impact, and whether any
real user data was accessed. Do not access, modify or keep other people's data beyond what
is needed to show the issue. Do not run denial-of-service or social-engineering tests.

**Our commitments (targets):** acknowledge within 3 business days · triage within 7 days ·
keep you informed · credit you if you wish.

## 2. Severity and fix timelines

| Severity | Examples | Target fix |
|---|---|---|
| Critical | Auth bypass, cross-venture data access, RCE, secret exposure | 72 hours (mitigate within 24h) |
| High | Stored XSS, privilege escalation, IDOR on private evidence | 7 days |
| Medium | CSRF on low-impact actions, missing rate limit, info leak | 30 days |
| Low | Hardening gaps, verbose headers | Next planned release |

Vulnerable dependencies follow the same timelines based on exploitability in ImpactX.

## 3. Handling process

1. Triage: reproduce, assign severity, identify affected data.
2. Contain: feature flag, config change or hotfix; rotate any exposed secret immediately.
3. Fix with a **regression test first**, then the fix, reviewed by a second person where possible.
4. Deploy, verify in production, and check logs for prior exploitation.
5. If personal data may have been affected, follow the incident process in
   [OPERATIONS.md](OPERATIONS.md), including NDPA 2023 breach-notification assessment.
6. Write a blameless post-incident note and update [THREAT_MODEL.md](THREAT_MODEL.md).

## 4. Security requirements (summary)

The full verification status is in [ASVS_CHECKLIST.md](ASVS_CHECKLIST.md). The
engineering rules are in [CLAUDE.md](../CLAUDE.md).

- **Authentication:** mature framework primitives only; Argon2id; minimum 12-character
  passwords with breach and common-password checks; throttling; email verification;
  MFA mandatory for all staff, reviewer and admin roles.
- **Authorisation:** server-side and deny by default; object-level checks on every private
  resource; role-based permissions separated per role; nothing trusted from the client.
- **Sessions:** Secure, HttpOnly, SameSite and `__Host-` cookies; rotate on login;
  invalidate on logout and password change; bounded lifetime.
- **Data protection:** data minimisation; private by default; explicit, revocable consent
  for public journals; encryption in transit (TLS) and at rest (managed DB/storage);
  documented retention.
- **Input/output:** server-side validation; ORM only; auto-escaping; strict CSP; no inline script.
- **Files:** type, size and content validation; private storage; signed short-lived URLs; malware scanning.
- **Configuration:** env-only secrets; production fails closed; separate environments;
  `check --deploy` in CI.
- **Logging:** structured JSON with request IDs; secrets redacted; security events logged;
  no sensitive data in logs.
- **AI:** single gateway; per-venture isolation; untrusted content fenced; no consequential
  actions; provider data-processing review before enabling.
- **Supply chain:** locked and hashed dependencies; release cooldown; pip-audit; Dependabot;
  SHA-pinned CI actions.

## 5. Secrets management

- Never commit secrets. `.env` is git-ignored; `.env.example` holds placeholders only.
- Deployed environments receive secrets from the hosting platform's secret manager.
- Rotate `DJANGO_SECRET_KEY` by moving the old key to `DJANGO_SECRET_KEY_FALLBACKS`,
  deploying, then removing it after the session lifetime (12 h).
- If a secret is ever committed, treat it as compromised: rotate first, then clean up.
  Never rewrite shared Git history without agreement.

## 6. Verification evidence

Every claim in the ASVS checklist links to a test, a setting, or a CI step. A control is
only marked "Implemented" if it is backed by an automated test or a CI check that has
actually been run.
