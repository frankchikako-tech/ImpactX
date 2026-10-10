from typing import Any, ClassVar

from django.contrib import admin
from django.http import HttpRequest, HttpResponse

from apps.access.policy import has_perm
from apps.access.roles import Perm

from .models import AuditEvent, EventType, Outcome
from .services import record


@admin.register(AuditEvent)
class AuditEventAdmin(admin.ModelAdmin[AuditEvent]):
    list_display = ("occurred_at", "event_type", "outcome", "actor_public_id", "target_public_id")
    list_filter = ("event_type", "outcome")
    search_fields = ("actor_public_id", "target_public_id", "request_id")
    readonly_fields: ClassVar = [f.name for f in AuditEvent._meta.fields]
    actions = None

    def has_view_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return has_perm(request.user, Perm.AUDIT_VIEW)

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    def has_change_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False

    def has_delete_permission(self, request: HttpRequest, obj: Any = None) -> bool:
        return False

    def changelist_view(self, request: HttpRequest, extra_context: Any = None) -> HttpResponse:
        if self.has_view_permission(request):
            record(
                EventType.AUDIT_VIEWED, Outcome.SUCCESS, request=request, metadata={"via": "admin"}
            )
        return super().changelist_view(request, extra_context)
