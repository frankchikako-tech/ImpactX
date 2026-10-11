"""Per-request MFA state and step-up enforcement for sensitive endpoints."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlencode

from allauth.account.authentication import get_authentication_records
from django.conf import settings
from django.contrib import messages
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.urls import reverse

from apps.audit.models import EventType, Outcome
from apps.audit.services import record

from .policy import SESSION_MFA_ATTR, has_active_authenticator

Handler = Callable[[HttpRequest], HttpResponse]

# allauth endpoints that change authentication attributes. For MFA users, POSTs
# to these need a second factor within MFA_STEP_UP_MAX_AGE (ASVS V7.5.1/V7.5.3).
STEP_UP_URL_NAMES = frozenset(
    {"account_email", "account_change_password", "account_set_password", "mfa_deactivate_totp"}
)


def session_passed_mfa(request: HttpRequest) -> bool:
    return any(rec.get("method") == "mfa" for rec in get_authentication_records(request))


def has_recent_mfa(request: HttpRequest, max_age: int | None = None) -> bool:
    window = settings.MFA_STEP_UP_MAX_AGE if max_age is None else max_age
    now = time.time()
    return any(
        rec.get("method") == "mfa" and now - float(rec.get("at", 0)) < window
        for rec in get_authentication_records(request)
    )


def step_up_redirect(request: HttpRequest, next_url: str) -> HttpResponse:
    record(
        EventType.STEP_UP_REQUIRED,
        Outcome.DENIED,
        request=request,
        metadata={"path": request.path[:200]},
    )
    messages.info(request, "For your security, confirm a code from your authenticator app.")
    query = urlencode({"next": next_url})
    return HttpResponseRedirect(f"{reverse('mfa_reauthenticate')}?{query}")


class PrivilegedSessionMiddleware:
    """Tell the authorisation policy whether this session completed MFA.

    Must run after AuthenticationMiddleware and allauth's AccountMiddleware.
    """

    def __init__(self, get_response: Handler) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            setattr(user, SESSION_MFA_ATTR, session_passed_mfa(request))
        return self.get_response(request)

    def process_view(
        self, request: HttpRequest, view_func: Any, view_args: Any, view_kwargs: Any
    ) -> HttpResponse | None:
        if request.method != "POST":
            return None
        match = getattr(request, "resolver_match", None)
        if match is None or match.url_name not in STEP_UP_URL_NAMES:
            return None
        user = request.user
        if not user.is_authenticated or not has_active_authenticator(user):
            return None  # non-MFA users rely on allauth's own reauthentication
        if has_recent_mfa(request):
            return None
        return step_up_redirect(request, request.path)
