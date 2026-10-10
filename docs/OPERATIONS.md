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
