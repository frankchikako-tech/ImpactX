"""View-level enforcement helpers. Views must use these rather than ad-hoc checks."""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import Any
from urllib.parse import urlencode

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ObjectDoesNotExist, PermissionDenied
from django.db.models import Model, QuerySet
from django.http import Http404, HttpRequest, HttpResponse, HttpResponseRedirect
from django.urls import reverse

from apps.audit.models import EventType, Outcome
from apps.audit.services import record

from .policy import can, has_active_authenticator, has_perm, privileges_withheld

View = Callable[..., HttpResponse]


def _audit_denial(request: HttpRequest, **metadata: Any) -> None:
    record(
        EventType.ACCESS_DENIED,
        Outcome.DENIED,
        request=request,
        metadata={"path": request.path[:200], **metadata},
    )


def permission_required(perm: str) -> Callable[[View], View]:
    """Require login, then a global permission. Denials return 403 and are audited."""

    def decorator(view: View) -> View:
        @wraps(view)
        @login_required
        def wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
            if not has_perm(request.user, perm):
                if privileges_withheld(request.user):
                    # Privileged role, but no MFA in this session: still denied,
                    # with a route to complete MFA instead of a bare 403.
                    record(
                        EventType.PRIVILEGE_WITHHELD,
                        Outcome.DENIED,
                        request=request,
                        metadata={"path": request.path[:200], "permission": perm},
                    )
                    messages.warning(
                        request,
                        "Staff tools need two-factor authentication. Set it up or "
                        "confirm a code to continue.",
                    )
                    return HttpResponseRedirect(reverse("accounts:security"))
                _audit_denial(request, permission=perm)
                raise PermissionDenied
            return view(request, *args, **kwargs)

        return wrapper

    return decorator


def get_object_for[M: Model](
    request: HttpRequest, queryset: QuerySet[M], action: str, **lookup: Any
) -> M:
    """Fetch one object and enforce the object-level policy.

    Returns 404 both when the object does not exist and when the user may not
    act on it, so identifiers cannot be probed for existence.
    """
    try:
        obj = queryset.get(**lookup)
    except (ObjectDoesNotExist, ValueError, TypeError):
        raise Http404 from None
    if not can(request.user, action, obj):
        _audit_denial(request, action=action, model=queryset.model._meta.label)
        raise Http404
    return obj


NextUrl = Callable[..., str]


def fresh_authentication_required(next_url: NextUrl) -> Callable[[View], View]:
    """Require recent authentication before a sensitive action.

    Users with an authenticator must have passed MFA within MFA_STEP_UP_MAX_AGE;
    others must have re-entered their password within allauth's
    REAUTHENTICATION_TIMEOUT. On failure the user is sent to confirm and then back
    to `next_url(request, **view_kwargs)` (a GET page: the POST is not replayed).
    """

    def decorator(view: View) -> View:
        @wraps(view)
        def wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
            from allauth.account.internal.flows.reauthentication import (
                did_recently_authenticate,
            )

            from .middleware import has_recent_mfa, step_up_redirect

            target = next_url(request, **kwargs)
            if has_active_authenticator(request.user):
                if not has_recent_mfa(request):
                    return step_up_redirect(request, target)
            elif not did_recently_authenticate(request):
                messages.info(request, "For your security, confirm your password.")
                query = urlencode({"next": target})
                return HttpResponseRedirect(f"{reverse('account_reauthenticate')}?{query}")
            return view(request, *args, **kwargs)

        return wrapper

    return decorator
