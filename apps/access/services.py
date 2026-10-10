"""Privilege-changing operations. The ONLY code path that alters roles or
account status. Every call is authorised here (not just in the view) and audited,
including denied attempts.

Invariants:
* Only holders of ``roles.assign`` may grant or revoke roles.
* Nobody may change their own roles or suspend or reactivate themselves
  (separation of duties; prevents self-escalation).
* The last active administrator cannot be revoked or suspended (avoids lockout).
* ``is_staff`` (Django admin access) is derived from the administrator role and
  never set directly. ``is_superuser`` is never granted by the application.
"""

from __future__ import annotations

from typing import Any

from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.http import HttpRequest
from django.utils import timezone

from apps.audit.models import EventType, Outcome
from apps.audit.services import record

from .models import RoleAssignment
from .policy import clear_cache, has_perm
from .roles import Perm, Role


class RoleChangeError(Exception):
    """A role change was valid in principle but conflicts with current state."""


def _deny(
    actor: Any, target: Any, reason: str, request: HttpRequest | None, **meta: Any
) -> PermissionDenied:
    record(
        EventType.ROLE_CHANGE_DENIED,
        Outcome.DENIED,
        request=request,
        actor_public_id=getattr(actor, "public_id", None),
        target_type="user",
        target_public_id=getattr(target, "public_id", None),
        metadata={"reason": reason, **meta},
    )
    return PermissionDenied(reason)


def _sync_staff_flag(user: Any) -> None:
    should_be_staff = (
        RoleAssignment.objects.active().filter(user=user, role=Role.ADMINISTRATOR).exists()
    )
    if user.is_staff != should_be_staff or user.is_superuser:
        user.is_staff = should_be_staff
        user.is_superuser = False
        user.save(update_fields=["is_staff", "is_superuser"])
    clear_cache(user)


def _active_admin_count() -> int:
    return (
        RoleAssignment.objects.active()
        .filter(role=Role.ADMINISTRATOR, user__is_active=True)
        .values("user")
        .distinct()
        .count()
    )


def _authorise_role_change(actor: Any, target: Any, role: str, request: HttpRequest | None) -> None:
    if role not in Role.values:
        raise _deny(actor, target, "unknown_role", request)
    if not has_perm(actor, Perm.ROLES_ASSIGN):
        raise _deny(actor, target, "missing_permission", request, role=role)
    if actor.pk == target.pk:
        raise _deny(actor, target, "self_modification", request, role=role)


class _LastAdministratorError(Exception):
    pass


def grant_role(
    actor: Any, target: Any, role: str, *, reason: str = "", request: HttpRequest | None = None
) -> RoleAssignment:
    # Authorisation (and any denial audit) happens outside the transaction so a
    # rollback can never erase the record of a denied attempt.
    _authorise_role_change(actor, target, role, request)
    with transaction.atomic():
        if RoleAssignment.objects.active().filter(user=target, role=role).exists():
            raise RoleChangeError("The user already holds this role.")
        assignment = RoleAssignment.objects.create(
            user=target, role=role, granted_by=actor, reason=reason[:200]
        )
        _sync_staff_flag(target)
    record(
        EventType.ROLE_GRANTED,
        Outcome.SUCCESS,
        request=request,
        actor_public_id=actor.public_id,
        target_type="user",
        target_public_id=target.public_id,
        metadata={"role": role},
    )
    return assignment


def revoke_role(
    actor: Any, target: Any, role: str, *, request: HttpRequest | None = None
) -> RoleAssignment:
    _authorise_role_change(actor, target, role, request)
    try:
        with transaction.atomic():
            assignment = (
                RoleAssignment.objects.active()
                .select_for_update()
                .filter(user=target, role=role)
                .first()
            )
            if assignment is None:
                raise RoleChangeError("The user does not hold this role.")
            if role == Role.ADMINISTRATOR and _active_admin_count() <= 1:
                raise _LastAdministratorError
            assignment.revoked_at = timezone.now()
            assignment.revoked_by = actor
            assignment.save(update_fields=["revoked_at", "revoked_by"])
            _sync_staff_flag(target)
    except _LastAdministratorError:
        raise _deny(actor, target, "last_administrator", request, role=role) from None
    record(
        EventType.ROLE_REVOKED,
        Outcome.SUCCESS,
        request=request,
        actor_public_id=actor.public_id,
        target_type="user",
        target_public_id=target.public_id,
        metadata={"role": role},
    )
    return assignment


def _authorise_status_change(actor: Any, target: Any, request: HttpRequest | None) -> None:
    if not has_perm(actor, Perm.USERS_SUSPEND):
        raise _deny(actor, target, "missing_permission", request, action="status_change")
    if actor.pk == target.pk:
        raise _deny(actor, target, "self_modification", request, action="status_change")


def suspend_user(
    actor: Any, target: Any, *, reason: str = "", request: HttpRequest | None = None
) -> None:
    """Deactivate an account. Existing sessions stop working on their next request
    because the authentication backend refuses inactive users."""
    _authorise_status_change(actor, target, request)
    try:
        with transaction.atomic():
            is_admin = (
                RoleAssignment.objects.active()
                .filter(user=target, role=Role.ADMINISTRATOR)
                .exists()
            )
            if is_admin and _active_admin_count() <= 1:
                raise _LastAdministratorError
            if not target.is_active:
                raise RoleChangeError("The account is already suspended.")
            target.is_active = False
            target.save(update_fields=["is_active"])
            clear_cache(target)
    except _LastAdministratorError:
        raise _deny(actor, target, "last_administrator", request, action="suspend") from None
    record(
        EventType.USER_SUSPENDED,
        Outcome.SUCCESS,
        request=request,
        actor_public_id=actor.public_id,
        target_type="user",
        target_public_id=target.public_id,
        metadata={"reason_given": bool(reason)},
    )


def reactivate_user(actor: Any, target: Any, *, request: HttpRequest | None = None) -> None:
    _authorise_status_change(actor, target, request)
    if target.is_active:
        raise RoleChangeError("The account is already active.")
    target.is_active = True
    target.save(update_fields=["is_active"])
    clear_cache(target)
    record(
        EventType.USER_REACTIVATED,
        Outcome.SUCCESS,
        request=request,
        actor_public_id=actor.public_id,
        target_type="user",
        target_public_id=target.public_id,
    )


def grant_role_by_system(target: Any, role: str, *, reason: str) -> RoleAssignment:
    """Grant a role without a human actor: self-registration (founder) and the
    bootstrap command. Never call this from a request handler with
    client-supplied role names."""
    if role not in Role.values:
        raise ValueError(role)
    with transaction.atomic():
        assignment, created = RoleAssignment.objects.get_or_create(
            user=target, role=role, revoked_at=None, defaults={"reason": reason[:200]}
        )
        _sync_staff_flag(target)
    if created:
        record(
            EventType.ROLE_GRANTED,
            Outcome.SUCCESS,
            target_type="user",
            target_public_id=target.public_id,
            metadata={"role": role, "granted_by": "system", "reason": reason[:80]},
        )
    return assignment
