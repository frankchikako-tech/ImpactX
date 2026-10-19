"""Health probes and safe error views.

Error views never expose stack traces, settings or exception messages; they
show a request ID the user can quote to support.
"""

from __future__ import annotations

import logging

from django.db import connection
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe

logger = logging.getLogger("impactx.health")


@require_safe
@never_cache
def live(request: HttpRequest) -> JsonResponse:
    """Liveness: the process is serving requests. No dependencies touched."""
    return JsonResponse({"status": "ok"})


@require_safe
@never_cache
def ready(request: HttpRequest) -> JsonResponse:
    """Readiness: required dependencies are reachable. Reveals no internals."""
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
    except Exception:
        logger.exception("Readiness check failed: database unavailable")
        return JsonResponse({"status": "unavailable"}, status=503)
    return JsonResponse({"status": "ok"})


def _error(request: HttpRequest, template: str, status: int) -> HttpResponse:
    return render(request, template, status=status)


def bad_request(request: HttpRequest, exception: Exception | None = None) -> HttpResponse:
    return _error(request, "errors/400.html", 400)


def permission_denied(request: HttpRequest, exception: Exception | None = None) -> HttpResponse:
    return _error(request, "errors/403.html", 403)


def page_not_found(request: HttpRequest, exception: Exception | None = None) -> HttpResponse:
    return _error(request, "errors/404.html", 404)


def server_error(request: HttpRequest) -> HttpResponse:
    return _error(request, "errors/500.html", 500)


def csrf_failure(request: HttpRequest, reason: str = "") -> HttpResponse:
    # `reason` is logged by django.security; it is not shown to the user.
    return _error(request, "errors/403_csrf.html", 403)


def too_many_requests(request: HttpRequest, exception: Exception | None = None) -> HttpResponse:
    from apps.audit.models import EventType, Outcome
    from apps.audit.services import record

    record(
        EventType.RATE_LIMITED,
        Outcome.DENIED,
        request=request,
        metadata={"path": request.path[:200]},
    )
    response = _error(request, "errors/429.html", 429)
    response["Retry-After"] = "60"
    return response


def service_unavailable(request: HttpRequest) -> HttpResponse:
    response = _error(request, "errors/503.html", 503)
    response["Retry-After"] = "30"
    return response


def email_unavailable(request: HttpRequest) -> HttpResponse:
    response = _error(request, "errors/503_email.html", 503)
    response["Retry-After"] = "3600"
    return response
