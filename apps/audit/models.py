"""Append-only security audit trail.

Integrity controls, in layers (see docs/THREAT_MODEL.md §4.10):

1. Application: instances cannot be saved twice or deleted; the queryset refuses
   bulk update/delete.
2. Database (PostgreSQL): a trigger rejects UPDATE, DELETE and TRUNCATE
   (migration 0002).
3. Every event is also emitted as a structured log line, so a copy exists outside
   the database once logs are shipped to external storage.

These are tamper-*resistant*, not tamper-proof: a database owner or superuser
can drop the trigger. Long-term integrity needs off-database, write-once storage.

Actors and targets are stored as UUID snapshots rather than foreign keys so that
deleting a user never cascades into, or blocks, the audit history.
"""

from __future__ import annotations

from typing import Any, ClassVar, NoReturn

from django.db import models
from django.db.models.functions import Now


class AuditImmutableError(Exception):
    """Raised on any attempt to change or remove an audit record."""


class EventType(models.TextChoices):
    LOGIN_SUCCEEDED = "auth.login_succeeded", "Login succeeded"
    LOGIN_FAILED = "auth.login_failed", "Login failed"
    LOGOUT = "auth.logout", "Logout"
    SIGNUP = "auth.signup", "Account registered"
    SIGNUP_BLOCKED = "auth.signup_blocked", "Registration attempted while closed"
    RATE_LIMITED = "auth.rate_limited", "Rate limit triggered"
    PASSWORD_CHANGED = "auth.password_changed", "Password changed"
    PASSWORD_RESET_REQUESTED = "auth.password_reset_requested", "Password reset requested"
    PASSWORD_RESET_COMPLETED = "auth.password_reset_completed", "Password reset completed"
    EMAIL_CONFIRMED = "auth.email_confirmed", "Email address verified"
    EMAIL_ADDED = "auth.email_added", "Email address added"
    EMAIL_REMOVED = "auth.email_removed", "Email address removed"
    EMAIL_CHANGED = "auth.email_changed", "Primary email address changed"
    ROLE_GRANTED = "access.role_granted", "Role granted"
    ROLE_REVOKED = "access.role_revoked", "Role revoked"
    ROLE_CHANGE_DENIED = "access.role_change_denied", "Role change denied"
    ACCESS_DENIED = "access.denied", "Access denied"
    USER_SUSPENDED = "account.suspended", "Account suspended"
    USER_REACTIVATED = "account.reactivated", "Account reactivated"
    PROFILE_UPDATED = "account.profile_updated", "Profile updated"
    AUDIT_VIEWED = "audit.viewed", "Audit log viewed"
    STORE_UNAVAILABLE = "system.store_unavailable", "Shared store unavailable"
    # Phase 2b: MFA
    MFA_ENABLED = "mfa.enabled", "Two-factor authentication enabled"
    MFA_DISABLED = "mfa.disabled", "Two-factor authentication disabled"
    MFA_SUCCEEDED = "mfa.succeeded", "Second factor accepted"
    MFA_FAILED = "mfa.failed", "Second factor rejected"
    MFA_RESET = "mfa.reset", "Two-factor authentication reset by an administrator"
    RECOVERY_CODES_GENERATED = "mfa.recovery_codes_generated", "Recovery codes generated"
    RECOVERY_CODE_USED = "mfa.recovery_code_used", "Recovery code used"
    PRIVILEGE_WITHHELD = "access.privilege_withheld", "Privileged access withheld (MFA incomplete)"
    STEP_UP_REQUIRED = "access.step_up_required", "Fresh second factor required"
    # Phase 2b: sessions
    SESSION_REVOKED = "session.revoked", "Session ended by user"
    SESSIONS_REVOKED_OTHERS = "session.revoked_others", "Other sessions ended by user"
    SESSIONS_REVOKED_ALL = "session.revoked_all", "All sessions ended"
    SESSION_IDLE_EXPIRED = "session.idle_expired", "Session ended after inactivity"
    # Phase 2b: passwords and detection
    BREACHED_PASSWORD_REJECTED = "auth.breached_password_rejected", "Breached password rejected"
    BREACH_CHECK_UNAVAILABLE = (
        "auth.breach_check_unavailable",
        "Breached-password check unavailable",
    )
    NEW_SOURCE_LOGIN = "detect.new_source_login", "Sign-in from a new network"
    REPEATED_FAILURES = "detect.repeated_failures", "Repeated failed sign-ins"
    REPEATED_MFA_FAILURES = "detect.repeated_mfa_failures", "Repeated second-factor failures"
    NOTIFICATION_SENT = "notify.sent", "Security notification sent"
    NOTIFICATION_SKIPPED = "notify.skipped", "Security notification not sent"
    NOTIFICATION_FAILED = "notify.failed", "Security notification failed"
    # Phase 2c
    EMAIL_UNAVAILABLE = (
        "system.email_unavailable",
        "Email-dependent action refused (email disabled)",
    )
    MFA_SECRET_UNAVAILABLE = "mfa.secret_unavailable", "Authenticator secret could not be decrypted"
    MFA_SECRETS_MAINTAINED = "mfa.secrets_maintained", "Authenticator secrets encrypted or re-keyed"
    SESSIONS_PURGED = "session.purged", "Expired and dead sessions purged"


class Outcome(models.TextChoices):
    SUCCESS = "success", "Success"
    FAILURE = "failure", "Failure"
    DENIED = "denied", "Denied"


class AuditEventQuerySet(models.QuerySet["AuditEvent"]):
    def update(self, **kwargs: Any) -> NoReturn:
        raise AuditImmutableError("Audit events cannot be updated.")

    def delete(self) -> NoReturn:
        raise AuditImmutableError("Audit events cannot be deleted.")


class AuditEvent(models.Model):
    occurred_at = models.DateTimeField(db_default=Now(), editable=False, db_index=True)
    event_type = models.CharField(max_length=64, choices=EventType.choices, db_index=True)
    outcome = models.CharField(max_length=16, choices=Outcome.choices)
    actor_public_id = models.UUIDField(null=True, blank=True, db_index=True)
    target_type = models.CharField(max_length=64, blank=True)
    target_public_id = models.UUIDField(null=True, blank=True, db_index=True)
    request_id = models.CharField(max_length=64, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    # Small, redacted, non-secret context only (see apps.audit.services.record).
    metadata = models.JSONField(default=dict, blank=True)

    objects: ClassVar[models.Manager[AuditEvent]] = AuditEventQuerySet.as_manager()

    class Meta:
        ordering: ClassVar = ["-occurred_at", "-id"]
        default_permissions = ("view",)
        indexes: ClassVar = [models.Index(fields=["event_type", "occurred_at"])]

    def __str__(self) -> str:
        return f"{self.event_type} ({self.outcome})"

    def save(self, *args: Any, **kwargs: Any) -> None:
        if self.pk is not None or not self._state.adding:
            raise AuditImmutableError("Audit events are append-only.")
        super().save(*args, **kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> NoReturn:
        raise AuditImmutableError("Audit events cannot be deleted.")
