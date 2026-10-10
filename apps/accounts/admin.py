"""User admin for administrators.

Privilege and status fields are read-only here. Roles, suspension and
reactivation go through the staff console, which calls the audited services in
apps.access.services. Accounts are not created or deleted from the admin.
"""

from typing import Any, ClassVar

from django.contrib import admin
from django.http import HttpRequest

from apps.access.policy import has_perm
from apps.access.roles import Perm

from .models import User


@admin.register(User)
class UserAdmin(admin.ModelAdmin[User]):
    ordering = ("email",)
    list_display = ("email", "full_name", "is_active", "is_staff", "date_joined")
    list_filter = ("is_active", "is_staff")
    search_fields = ("email", "full_name")
    fields = (
        "public_id",
        "email",
        "full_name",
        "preferred_name",
        "is_active",
        "is_staff",
        "last_login",
        "date_joined",
    )
    # Only display names are editable; email changes must be re-verified by the user.
    readonly_fields: ClassVar = [
        "public_id",
        "email",
        "is_active",
        "is_staff",
        "last_login",
        "date_joined",
    ]

    def has_view_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return has_perm(request.user, Perm.USERS_VIEW)

    def has_change_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return has_perm(request.user, Perm.ADMIN_SITE)

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_delete_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False
