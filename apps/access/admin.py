from typing import Any, ClassVar

from django.contrib import admin
from django.http import HttpRequest

from .models import RoleAssignment
from .policy import has_perm
from .roles import Perm


@admin.register(RoleAssignment)
class RoleAssignmentAdmin(admin.ModelAdmin[RoleAssignment]):
    """Read-only. Roles change only through the staff console (audited services)."""

    list_display = ("user", "role", "granted_at", "granted_by", "revoked_at")
    list_filter = ("role",)
    search_fields = ("user__email",)
    readonly_fields: ClassVar = [f.name for f in RoleAssignment._meta.fields]

    def has_view_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return has_perm(request.user, Perm.ROLES_ASSIGN)

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False

    def has_delete_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False
