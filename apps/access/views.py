"""Staff console: user directory, role management, suspension, audit log.

Each view enforces a global permission (decorator) and, for a specific user,
the object-level policy (get_object_for). The services re-authorise every change.
Privilege-changing POSTs require a recent password re-entry (allauth
reauthentication).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, cast

from allauth.account.decorators import reauthentication_required as _reauth
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods, require_POST

from apps.accounts.models import User
from apps.audit.models import AuditEvent, EventType, Outcome
from apps.audit.services import record

from . import services
from .decorators import get_object_for, permission_required
from .forms import RoleChangeForm, SuspendForm
from .models import RoleAssignment
from .policy import can
from .roles import Perm, Role

PAGE_SIZE = 25

# allauth is untyped; this keeps view signatures checked.
reauthentication_required = cast(
    Callable[[Callable[..., HttpResponse]], Callable[..., HttpResponse]], _reauth
)


@require_http_methods(["GET", "HEAD"])
@permission_required(Perm.STAFF_CONSOLE)
def index(request: HttpRequest) -> HttpResponse:
    return redirect("access:users")


@require_http_methods(["GET", "HEAD"])
@permission_required(Perm.USERS_VIEW)
def user_list(request: HttpRequest) -> HttpResponse:
    query = request.GET.get("q", "").strip()[:254]
    users = User.objects.order_by("email").only(
        "public_id", "email", "full_name", "is_active", "date_joined"
    )
    if query:
        users = users.filter(email__icontains=query)
    page = Paginator(users, PAGE_SIZE).get_page(request.GET.get("page"))
    return render(request, "access/user_list.html", {"page": page, "query": query})


@require_http_methods(["GET", "HEAD"])
@permission_required(Perm.USERS_VIEW)
def user_detail(request: HttpRequest, public_id: Any) -> HttpResponse:
    target = get_object_for(request, User.objects.all(), "view", public_id=public_id)
    assignments = RoleAssignment.objects.filter(user=target).order_by("-granted_at")
    active_roles = {a.role for a in assignments if a.revoked_at is None}
    return render(
        request,
        "access/user_detail.html",
        {
            "target": target,
            "assignments": assignments,
            "grantable_roles": [r for r in Role if r.value not in active_roles],
            "active_roles": [r for r in Role if r.value in active_roles],
            "can_manage_roles": can(request.user, "manage_roles", target),
            "can_change_status": can(request.user, "suspend", target),
        },
    )


def _run(request: HttpRequest, target: User, action: Any, success: str) -> HttpResponse:
    try:
        action()
    except services.RoleChangeError as exc:
        messages.error(request, str(exc))
    except PermissionDenied:
        messages.error(request, "That change is not allowed.")
    else:
        messages.success(request, success)
    return redirect("access:user_detail", public_id=target.public_id)


@require_POST
@permission_required(Perm.ROLES_ASSIGN)
@reauthentication_required
def grant_role(request: HttpRequest, public_id: Any) -> HttpResponse:
    target = get_object_for(request, User.objects.all(), "manage_roles", public_id=public_id)
    form = RoleChangeForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Choose a valid role.")
        return redirect("access:user_detail", public_id=target.public_id)
    role, reason = form.cleaned_data["role"], form.cleaned_data["reason"]
    return _run(
        request,
        target,
        lambda: services.grant_role(request.user, target, role, reason=reason, request=request),
        f"Granted the {Role(role).label} role.",
    )


@require_POST
@permission_required(Perm.ROLES_ASSIGN)
@reauthentication_required
def revoke_role(request: HttpRequest, public_id: Any) -> HttpResponse:
    target = get_object_for(request, User.objects.all(), "manage_roles", public_id=public_id)
    form = RoleChangeForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Choose a valid role.")
        return redirect("access:user_detail", public_id=target.public_id)
    role = form.cleaned_data["role"]
    return _run(
        request,
        target,
        lambda: services.revoke_role(request.user, target, role, request=request),
        f"Revoked the {Role(role).label} role.",
    )


@require_POST
@permission_required(Perm.USERS_SUSPEND)
@reauthentication_required
def suspend(request: HttpRequest, public_id: Any) -> HttpResponse:
    target = get_object_for(request, User.objects.all(), "suspend", public_id=public_id)
    form = SuspendForm(request.POST)
    reason = form.cleaned_data["reason"] if form.is_valid() else ""
    return _run(
        request,
        target,
        lambda: services.suspend_user(request.user, target, reason=reason, request=request),
        "Account suspended. Their sessions end on their next request.",
    )


@require_POST
@permission_required(Perm.USERS_SUSPEND)
@reauthentication_required
def reactivate(request: HttpRequest, public_id: Any) -> HttpResponse:
    target = get_object_for(request, User.objects.all(), "reactivate", public_id=public_id)
    return _run(
        request,
        target,
        lambda: services.reactivate_user(request.user, target, request=request),
        "Account reactivated.",
    )


@require_http_methods(["GET", "HEAD"])
@permission_required(Perm.AUDIT_VIEW)
def audit_log(request: HttpRequest) -> HttpResponse:
    event_type = request.GET.get("type", "")
    if event_type not in EventType.values:
        event_type = ""
    # Record the view *before* querying: the paginator counts rows eagerly but
    # fetches them lazily, so a later insert would push the oldest row off the page.
    record(
        EventType.AUDIT_VIEWED,
        Outcome.SUCCESS,
        request=request,
        metadata={"via": "console", "filter": event_type or None},
    )
    events = AuditEvent.objects.all()
    if event_type:
        events = events.filter(event_type=event_type)
    page = Paginator(events, 50).get_page(request.GET.get("page"))
    return render(
        request,
        "access/audit_log.html",
        {"page": page, "event_types": EventType.choices, "selected_type": event_type},
    )
