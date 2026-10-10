"""Signed-in account pages. Every view acts on request.user only; no view here
accepts a user identifier from the client."""

from __future__ import annotations

from typing import cast

from allauth.account.models import EmailAddress
from django.contrib import messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods

from apps.access.decorators import permission_required
from apps.access.policy import has_perm, roles_of
from apps.access.roles import Perm, Role
from apps.audit.models import EventType, Outcome
from apps.audit.services import record

from .forms import ProfileForm
from .models import User


@require_http_methods(["GET", "HEAD"])
@permission_required(Perm.ACCOUNT_SELF_SERVICE)
def dashboard(request: HttpRequest) -> HttpResponse:
    user = request.user
    role_labels = [Role(r).label for r in sorted(roles_of(user))]
    primary = EmailAddress.objects.filter(user=user, primary=True).first()
    return render(
        request,
        "accounts/dashboard.html",
        {
            "role_labels": role_labels,
            "email_verified": bool(primary and primary.verified),
            "can_open_staff_console": has_perm(user, Perm.STAFF_CONSOLE),
        },
    )


@require_http_methods(["GET", "HEAD", "POST"])
@permission_required(Perm.ACCOUNT_SELF_SERVICE)
def profile(request: HttpRequest) -> HttpResponse:
    user = cast(User, request.user)  # permission_required guarantees an authenticated user
    form = ProfileForm(request.POST or None, instance=user)
    if request.method == "POST" and form.is_valid():
        form.save()
        record(
            EventType.PROFILE_UPDATED,
            Outcome.SUCCESS,
            request=request,
            target_type="user",
            target_public_id=user.public_id,
            metadata={"fields": sorted(form.changed_data)},
        )
        messages.success(request, "Your profile has been updated.")
        return redirect("accounts:profile")
    return render(request, "accounts/profile.html", {"form": form})
