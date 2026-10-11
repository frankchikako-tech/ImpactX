"""Signed-in account pages. Every view acts on request.user only; no view here
accepts a user identifier from the client. Session handles are opaque digests
resolved only among the requesting user's own sessions."""

from __future__ import annotations

from typing import cast

from allauth.account.models import EmailAddress
from django.contrib import messages
from django.contrib.auth import logout
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.http import require_http_methods, require_POST

from apps.access.decorators import fresh_authentication_required, permission_required
from apps.access.middleware import session_passed_mfa
from apps.access.policy import has_perm, holds_privileged_role, privileges_withheld, roles_of
from apps.access.roles import Perm, Role
from apps.audit.models import EventType, Outcome
from apps.audit.services import record

from . import mfa
from . import sessions as session_utils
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
            "privileges_withheld": privileges_withheld(user),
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


# ------------------------------------------------------------- security


def _security_url(request: HttpRequest, **kwargs: object) -> str:
    return reverse("accounts:security")


def _sessions_url(request: HttpRequest, **kwargs: object) -> str:
    return reverse("accounts:sessions")


@require_http_methods(["GET", "HEAD"])
@permission_required(Perm.ACCOUNT_SELF_SERVICE)
def security(request: HttpRequest) -> HttpResponse:
    user = cast(User, request.user)
    enrolled = mfa.has_totp(user)
    privileged = holds_privileged_role(user)
    return render(
        request,
        "accounts/security.html",
        {
            "mfa_enrolled": enrolled,
            "session_mfa": session_passed_mfa(request),
            "privileged": privileged,
            "withheld": privileges_withheld(user),
            "recovery_remaining": mfa.remaining_recovery_codes(user) if enrolled else 0,
            "can_disable_mfa": enrolled and not privileged,
        },
    )


@require_http_methods(["GET", "HEAD", "POST"])
@permission_required(Perm.ACCOUNT_SELF_SERVICE)
def recovery_codes(request: HttpRequest) -> HttpResponse:
    user = cast(User, request.user)
    if not mfa.has_totp(user):
        messages.info(request, "Set up an authenticator app first.")
        return redirect("accounts:security")
    if request.method != "POST":
        return render(
            request,
            "accounts/recovery_codes.html",
            {"remaining": mfa.remaining_recovery_codes(user), "codes": None},
        )
    return _generate_recovery_codes(request)


@fresh_authentication_required(_security_url)
def _generate_recovery_codes(request: HttpRequest) -> HttpResponse:
    user = cast(User, request.user)
    codes = mfa.generate_recovery_codes(user)
    record(
        EventType.RECOVERY_CODES_GENERATED,
        Outcome.SUCCESS,
        request=request,
        target_type="user",
        target_public_id=user.public_id,
        metadata={"count": len(codes)},
    )
    response = render(
        request, "accounts/recovery_codes.html", {"codes": codes, "remaining": len(codes)}
    )
    response["Cache-Control"] = "no-store"  # shown once; never cache this page
    return response


@require_http_methods(["GET", "HEAD"])
@permission_required(Perm.ACCOUNT_SELF_SERVICE)
def sessions(request: HttpRequest) -> HttpResponse:
    return render(
        request, "accounts/sessions.html", {"sessions": session_utils.list_sessions(request)}
    )


@require_POST
@permission_required(Perm.ACCOUNT_SELF_SERVICE)
@fresh_authentication_required(_sessions_url)
def end_session(request: HttpRequest, handle: str) -> HttpResponse:
    user = cast(User, request.user)
    target = session_utils.find_session(user, handle)
    if target is None:
        raise Http404
    is_current = target.session_key == request.session.session_key
    target.end()
    record(
        EventType.SESSION_REVOKED,
        Outcome.SUCCESS,
        request=request,
        target_type="user",
        target_public_id=user.public_id,
        metadata={"current": is_current},
    )
    if is_current:
        logout(request)
        return redirect("account_login")
    messages.success(request, "That session has been signed out.")
    return redirect("accounts:sessions")


@require_POST
@permission_required(Perm.ACCOUNT_SELF_SERVICE)
@fresh_authentication_required(_sessions_url)
def end_other_sessions(request: HttpRequest) -> HttpResponse:
    user = cast(User, request.user)
    ended = session_utils.end_sessions(user, keep_session_key=request.session.session_key)
    record(
        EventType.SESSIONS_REVOKED_OTHERS,
        Outcome.SUCCESS,
        request=request,
        target_type="user",
        target_public_id=user.public_id,
        metadata={"count": ended},
    )
    plural = "" if ended == 1 else "s"
    messages.success(request, f"Signed out of {ended} other session{plural}.")
    return redirect("accounts:sessions")
