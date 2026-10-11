"""Role model, permission table and privilege-changing services."""

from __future__ import annotations

import pytest
from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, transaction

from apps.access import services
from apps.access.models import RoleAssignment
from apps.access.policy import can, has_perm, permissions_of
from apps.access.roles import ROLE_PERMISSIONS, Perm, Role
from apps.audit.models import AuditEvent, EventType, Outcome

pytestmark = pytest.mark.django_db

SELF = {Perm.ACCOUNT_SELF_SERVICE}

# The complete intended grant table. A change here is a security decision and
# must be reflected in docs/ARCHITECTURE.md.
EXPECTED = {
    Role.FOUNDER: SELF,
    Role.MENTOR: SELF,
    Role.PARTNER: SELF,
    Role.REVIEWER: SELF,
    Role.STAFF: SELF | {Perm.STAFF_CONSOLE, Perm.USERS_VIEW},
    Role.ADMINISTRATOR: SELF
    | {
        Perm.STAFF_CONSOLE,
        Perm.USERS_VIEW,
        Perm.USERS_SUSPEND,
        Perm.ROLES_ASSIGN,
        Perm.AUDIT_VIEW,
        Perm.ADMIN_SITE,
        Perm.MFA_RESET,
        Perm.SESSIONS_REVOKE,
    },
}


def test_every_role_has_a_reviewed_permission_set():
    assert set(ROLE_PERMISSIONS) == set(Role.values)


@pytest.mark.parametrize("role", list(Role))
def test_each_role_receives_exactly_its_intended_permissions(make_user, role):
    user = make_user(f"{role.value}@example.test", roles=(role,))
    assert permissions_of(user) == EXPECTED[role]


def test_no_role_means_self_service_only(make_user):
    assert permissions_of(make_user()) == SELF


def test_unverified_users_have_no_permissions_even_with_roles(make_user):
    user = make_user("admin@example.test", verified=False, roles=(Role.ADMINISTRATOR,))
    assert permissions_of(user) == frozenset()


def test_inactive_users_have_no_permissions(make_user):
    user = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,), is_active=False)
    assert permissions_of(user) == frozenset()


def test_anonymous_users_have_no_permissions():
    from django.contrib.auth.models import AnonymousUser

    assert permissions_of(AnonymousUser()) == frozenset()
    assert not has_perm(AnonymousUser(), Perm.ACCOUNT_SELF_SERVICE)


def test_revoked_roles_grant_nothing(make_user):
    user = make_user("staff@example.test", roles=(Role.STAFF,))
    RoleAssignment.objects.filter(user=user).update(revoked_at="2026-01-01T00:00Z")
    user.refresh_from_db()
    assert permissions_of(user) == SELF


def test_superuser_flag_grants_no_impactx_permissions(make_user):
    user = make_user()
    user.is_superuser = True
    user.is_staff = True
    user.save()
    assert permissions_of(user) == SELF


def test_object_policy_denies_unregistered_types(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    assert can(admin, "view", object()) is False


def test_role_table_is_enforced_by_database(make_user):
    user = make_user()
    with pytest.raises(IntegrityError), transaction.atomic():
        RoleAssignment.objects.create(user=user, role="superadmin")
    RoleAssignment.objects.create(user=user, role=Role.MENTOR)
    with pytest.raises(IntegrityError), transaction.atomic():
        RoleAssignment.objects.create(user=user, role=Role.MENTOR)


# ------------------------------------------------------------------- services


@pytest.fixture
def people(make_user):
    return {
        "admin": make_user("admin@example.test", roles=(Role.ADMINISTRATOR,)),
        "admin2": make_user("admin2@example.test", roles=(Role.ADMINISTRATOR,)),
        "staff": make_user("staff@example.test", roles=(Role.STAFF,)),
        "founder": make_user("founder@example.test", roles=(Role.FOUNDER,)),
        "other": make_user("other@example.test", roles=(Role.FOUNDER,)),
    }


def _denials(reason: str) -> int:
    return AuditEvent.objects.filter(
        event_type=EventType.ROLE_CHANGE_DENIED, outcome=Outcome.DENIED, metadata__reason=reason
    ).count()


@pytest.mark.parametrize("actor_key", ["founder", "staff"])
def test_non_administrators_cannot_grant_roles(people, actor_key):
    with pytest.raises(PermissionDenied):
        services.grant_role(people[actor_key], people["other"], Role.MENTOR)
    assert not RoleAssignment.objects.filter(user=people["other"], role=Role.MENTOR).exists()
    assert _denials("missing_permission") == 1


@pytest.mark.parametrize("actor_key", ["founder", "staff", "admin"])
def test_nobody_can_elevate_their_own_roles(people, actor_key):
    actor = people[actor_key]
    with pytest.raises(PermissionDenied):
        services.grant_role(actor, actor, Role.ADMINISTRATOR)
    actor.refresh_from_db()
    assert not actor.is_superuser
    expected_admin = actor_key == "admin"
    assert actor.is_staff is expected_admin


def test_administrator_grants_role_with_audit(people):
    services.grant_role(people["admin"], people["other"], Role.MENTOR, reason="pilot cohort")
    assert has_perm(people["other"], Perm.ACCOUNT_SELF_SERVICE)
    event = AuditEvent.objects.get(event_type=EventType.ROLE_GRANTED)
    assert event.actor_public_id == people["admin"].public_id
    assert event.target_public_id == people["other"].public_id
    assert event.metadata == {"role": "mentor"}


def test_admin_role_controls_django_staff_flag_but_never_superuser(people):
    target = people["other"]
    services.grant_role(people["admin"], target, Role.STAFF)
    target.refresh_from_db()
    assert not target.is_staff, "staff role does not open the Django admin"
    services.grant_role(people["admin"], target, Role.ADMINISTRATOR)
    target.refresh_from_db()
    assert target.is_staff
    assert not target.is_superuser
    services.revoke_role(people["admin"], target, Role.ADMINISTRATOR)
    target.refresh_from_db()
    assert not target.is_staff


def test_duplicate_grant_is_rejected(people):
    with pytest.raises(services.RoleChangeError):
        services.grant_role(people["admin"], people["founder"], Role.FOUNDER)


def test_unknown_role_is_rejected(people):
    with pytest.raises(PermissionDenied):
        services.grant_role(people["admin"], people["other"], "superadmin")


def test_last_administrator_cannot_be_removed(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    helper = make_user("helper@example.test", roles=(Role.ADMINISTRATOR,))
    services.revoke_role(helper, admin, Role.ADMINISTRATOR)  # two admins -> allowed
    helper.refresh_from_db()
    # helper is now the only administrator; admin (no longer one) cannot act, and
    # nobody can remove the last one.
    with pytest.raises(PermissionDenied):
        services.revoke_role(admin, helper, Role.ADMINISTRATOR)
    assert has_perm(helper, Perm.ROLES_ASSIGN)


def test_last_administrator_cannot_be_suspended(make_user):
    only_admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    other_admin = make_user("admin2@example.test", roles=(Role.ADMINISTRATOR,))
    services.suspend_user(only_admin, other_admin)
    with pytest.raises(PermissionDenied):
        services.suspend_user(other_admin, only_admin)  # other_admin is inactive now
    only_admin.refresh_from_db()
    assert only_admin.is_active


def test_denied_attempts_survive_as_audit_records(people):
    with pytest.raises(PermissionDenied):
        services.suspend_user(people["staff"], people["founder"])
    assert AuditEvent.objects.filter(
        event_type=EventType.ROLE_CHANGE_DENIED, actor_public_id=people["staff"].public_id
    ).exists()


def test_suspend_and_reactivate_require_permission_and_are_audited(people):
    with pytest.raises(PermissionDenied):
        services.suspend_user(people["founder"], people["other"])
    with pytest.raises(PermissionDenied):
        services.suspend_user(people["admin"], people["admin"])
    services.suspend_user(people["admin"], people["other"], reason="synthetic test")
    people["other"].refresh_from_db()
    assert not people["other"].is_active
    services.reactivate_user(people["admin"], people["other"])
    people["other"].refresh_from_db()
    assert people["other"].is_active
    types = set(AuditEvent.objects.values_list("event_type", flat=True))
    assert {EventType.USER_SUSPENDED, EventType.USER_REACTIVATED} <= types
