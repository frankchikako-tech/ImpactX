"""Object-level policies for models owned by the identity layer.

Future modules register their own (e.g. Venture: owner/member/assigned reviewer)
following the same shape. See docs/ARCHITECTURE.md §Authorisation.
"""

from __future__ import annotations

from typing import Any

from apps.accounts.models import User

from .policy import has_perm, register_object_policy
from .roles import Perm


@register_object_policy(User)
def user_policy(actor: Any, action: str, target: User) -> bool:
    is_self = actor.pk == target.pk
    if action == "view":
        return is_self or has_perm(actor, Perm.USERS_VIEW)
    if action == "edit_profile":
        return is_self and has_perm(actor, Perm.ACCOUNT_SELF_SERVICE)
    if action in {"suspend", "reactivate"}:
        return not is_self and has_perm(actor, Perm.USERS_SUSPEND)
    if action == "manage_roles":
        return not is_self and has_perm(actor, Perm.ROLES_ASSIGN)
    if action == "reset_mfa":
        return not is_self and has_perm(actor, Perm.MFA_RESET)
    if action == "revoke_sessions":
        return not is_self and has_perm(actor, Perm.SESSIONS_REVOKE)
    return False
