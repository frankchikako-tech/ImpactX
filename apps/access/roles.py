"""Roles and the permissions each one grants.

Permissions are defined in code, not edited through the admin, so every grant
is reviewable in a diff and covered by tests (tests/test_access_roles.py).
A permission not listed here is denied. Adding one means updating this table,
its tests and docs/ARCHITECTURE.md §Authorisation.
"""

from __future__ import annotations

from django.db import models


class Role(models.TextChoices):
    FOUNDER = "founder", "Founder"
    MENTOR = "mentor", "Mentor"
    PARTNER = "partner", "Employer or corporate partner"
    REVIEWER = "reviewer", "Reviewer"
    STAFF = "staff", "ImpactX staff"
    ADMINISTRATOR = "administrator", "Administrator"


class Perm(models.TextChoices):
    # Self-service. Object scope is always "own account" and enforced in views.
    ACCOUNT_SELF_SERVICE = "account.self_service", "Manage own account"
    # Staff console
    STAFF_CONSOLE = "staff.console", "Open the staff console"
    USERS_VIEW = "users.view", "View the user directory and user details"
    USERS_SUSPEND = "users.suspend", "Suspend and reactivate accounts"
    ROLES_ASSIGN = "roles.assign", "Grant and revoke roles"
    AUDIT_VIEW = "audit.view", "View the security audit log"
    MFA_RESET = "mfa.reset", "Reset another user's two-factor authentication"
    SESSIONS_REVOKE = "sessions.revoke", "End another user's sessions"
    ADMIN_SITE = "admin.site", "Use the Django administration site"


# Every authenticated, active, verified user can manage their own account.
BASELINE_PERMISSIONS: frozenset[str] = frozenset({Perm.ACCOUNT_SELF_SERVICE})

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    # Founder, mentor, partner and reviewer powers are object-scoped (ventures,
    # assignments) and arrive with their modules. Until then they hold only the
    # baseline; holding the role grants nothing global.
    Role.FOUNDER: frozenset(),
    Role.MENTOR: frozenset(),
    Role.PARTNER: frozenset(),
    Role.REVIEWER: frozenset(),
    # Staff: support duties. Can look people up; cannot change privileges,
    # suspend accounts or read the audit log.
    Role.STAFF: frozenset({Perm.STAFF_CONSOLE, Perm.USERS_VIEW}),
    Role.ADMINISTRATOR: frozenset(
        {
            Perm.STAFF_CONSOLE,
            Perm.USERS_VIEW,
            Perm.USERS_SUSPEND,
            Perm.ROLES_ASSIGN,
            Perm.AUDIT_VIEW,
            Perm.ADMIN_SITE,
            Perm.MFA_RESET,
            Perm.SESSIONS_REVOKE,
        }
    ),
}

# Roles whose holders can reach staff tooling. Granting these requires an
# administrator and is always audited. Their permissions are only effective in a
# session that completed MFA (apps.access.policy.permissions_of).
PRIVILEGED_ROLES: frozenset[str] = frozenset({Role.STAFF, Role.ADMINISTRATOR})
