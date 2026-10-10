from typing import Any

from django.http import HttpRequest

from .policy import has_perm
from .roles import Perm


def staff_nav(request: HttpRequest) -> dict[str, Any]:
    """Navigation hints for staff pages only. Display only; views enforce access."""
    if not request.path.startswith("/staff/"):
        return {}
    section = "audit" if request.path.startswith("/staff/audit/") else "people"
    return {"nav_section": section, "can_view_audit": has_perm(request.user, Perm.AUDIT_VIEW)}
