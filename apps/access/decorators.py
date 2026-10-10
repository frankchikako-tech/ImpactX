"""View-level enforcement helpers. Views must use these rather than ad-hoc checks."""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import Any

from django.contrib.auth.decorators import login_required
from django.core.exceptions import ObjectDoesNotExist, PermissionDenied
from django.db.models import Model, QuerySet
from django.http import Http404, HttpRequest, HttpResponse

from apps.audit.models import EventType, Outcome
from apps.audit.services import record

from .policy import can, has_perm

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
