"""Authorisation decisions. Deny by default.

Two layers, always both:

* ``has_perm(user, perm)``: may this user perform this *kind* of action at all?
  Derived from active role assignments (apps.access.roles).
* ``can(user, action, obj)``: may this user perform the action on *this object*?
  Each model registers an object policy; unregistered types are denied.

Authentication (who you are) is separate: an inactive or unverified account has
no permissions regardless of roles.

Privileged roles (staff, administrator) additionally require MFA (ADR-018): their
permissions are granted only when the account has an active authenticator AND the
current session completed a second factor. The session flag is set from allauth's
authentication records by apps.access.middleware.PrivilegedSessionMiddleware;
code running outside a request (CLI, background jobs) never gets privileged
permissions from roles.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol

from allauth.account.models import EmailAddress

from .roles import BASELINE_PERMISSIONS, PRIVILEGED_ROLES, ROLE_PERMISSIONS

_CACHE_ATTR = "_impactx_access_cache"
# Set per request by PrivilegedSessionMiddleware: did this session pass MFA?
SESSION_MFA_ATTR = "_impactx_session_mfa"


class _UserLike(Protocol):
    pk: Any
    is_authenticated: bool
    is_active: bool


def _cache(user: Any) -> dict[str, Any]:
    cached: dict[str, Any] | None = getattr(user, _CACHE_ATTR, None)
    if cached is None:
        cached = {}
        setattr(user, _CACHE_ATTR, cached)
    return cached


def clear_cache(user: Any) -> None:
    if hasattr(user, _CACHE_ATTR):
        delattr(user, _CACHE_ATTR)


def is_verified(user: Any) -> bool:
    cache = _cache(user)
    if "verified" not in cache:
        cache["verified"] = EmailAddress.objects.filter(
            user=user, verified=True, primary=True
        ).exists()
    return bool(cache["verified"])


def roles_of(user: Any) -> frozenset[str]:
    if not getattr(user, "is_authenticated", False) or not user.is_active:
        return frozenset()
    cache = _cache(user)
    if "roles" not in cache:
        from .models import RoleAssignment

        cache["roles"] = frozenset(
            RoleAssignment.objects.active().filter(user=user).values_list("role", flat=True)
        )
    roles: frozenset[str] = cache["roles"]
    return roles


def holds_privileged_role(user: Any) -> bool:
    return bool(roles_of(user) & PRIVILEGED_ROLES)


def has_active_authenticator(user: Any) -> bool:
    cache = _cache(user)
    if "has_totp" not in cache:
        from allauth.mfa.models import Authenticator

        cache["has_totp"] = Authenticator.objects.filter(
            user_id=user.pk, type=Authenticator.Type.TOTP
        ).exists()
    return bool(cache["has_totp"])


def mfa_satisfied(user: Any) -> bool:
    """Account has an authenticator and this session completed a second factor."""
    return bool(getattr(user, SESSION_MFA_ATTR, False)) and has_active_authenticator(user)


def privileges_withheld(user: Any) -> bool:
    """True when the user holds a privileged role but MFA is incomplete."""
    if not getattr(user, "is_authenticated", False) or not user.is_active:
        return False
    return holds_privileged_role(user) and not mfa_satisfied(user)


def permissions_of(user: Any) -> frozenset[str]:
    if not getattr(user, "is_authenticated", False) or not user.is_active:
        return frozenset()
    if not is_verified(user):
        return frozenset()
    perms: set[str] = set(BASELINE_PERMISSIONS)
    privileged_ok: bool | None = None
    for role in roles_of(user):
        if role in PRIVILEGED_ROLES:
            if privileged_ok is None:
                privileged_ok = mfa_satisfied(user)
            if not privileged_ok:
                continue  # withheld until MFA is enrolled and used in this session
        perms |= ROLE_PERMISSIONS.get(role, frozenset())
    return frozenset(perms)


def has_perm(user: Any, perm: str) -> bool:
    return perm in permissions_of(user)


ObjectPolicy = Callable[[Any, str, Any], bool]
_OBJECT_POLICIES: dict[type, ObjectPolicy] = {}


def register_object_policy(model: type) -> Callable[[ObjectPolicy], ObjectPolicy]:
    """Register the object-level policy for a model. One policy per model."""

    def decorator(func: ObjectPolicy) -> ObjectPolicy:
        if model in _OBJECT_POLICIES:
            raise ValueError(f"An object policy for {model.__name__} is already registered.")
        _OBJECT_POLICIES[model] = func
        return func

    return decorator


def can(user: Any, action: str, obj: Any) -> bool:
    """Object-level check. Unknown object types and anonymous users are denied."""
    if not getattr(user, "is_authenticated", False) or not user.is_active:
        return False
    policy = _OBJECT_POLICIES.get(type(obj))
    if policy is None:
        return False
    return bool(policy(user, action, obj))
