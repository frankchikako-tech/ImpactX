"""Cross-cutting HTTP middleware owned by the core module."""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from contextvars import ContextVar

from django.conf import settings
from django.http import HttpRequest, HttpResponse

try:  # redis is a production dependency; locally the cache is in-memory.
    from redis.exceptions import RedisError

    _STORE_ERRORS: tuple[type[BaseException], ...] = (RedisError,)
except ImportError:  # pragma: no cover
    _STORE_ERRORS = ()

request_id_var: ContextVar[str] = ContextVar("request_id", default="-")

# Accept an upstream request ID only if it is short and strictly alphanumeric
# (plus - and _) so it cannot be used for log injection.
_SAFE_REQUEST_ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")

Handler = Callable[[HttpRequest], HttpResponse]

LOGOUT_PATH = "/account/logout/"


class RequestIDMiddleware:
    """Attach a correlation ID to every request, its logs and its response."""

    header = "HTTP_X_REQUEST_ID"

    def __init__(self, get_response: Handler) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        incoming = request.META.get(self.header, "")
        request_id = incoming if _SAFE_REQUEST_ID.match(incoming) else uuid.uuid4().hex
        request.request_id = request_id  # type: ignore[attr-defined]
        token = request_id_var.set(request_id)
        try:
            response = self.get_response(request)
        finally:
            request_id_var.reset(token)
        response["X-Request-ID"] = request_id
        return response


class SecurityHeadersMiddleware:
    """Headers Django's SecurityMiddleware does not set itself."""

    def __init__(self, get_response: Handler) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        response = self.get_response(request)
        response.setdefault("Permissions-Policy", settings.PERMISSIONS_POLICY)
        response.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        # Responses for signed-in users may contain private data: never cache them
        # in shared or browser caches.
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            response["Cache-Control"] = "no-store"
        elif (
            request.method == "POST"
            and request.path == LOGOUT_PATH
            and response.status_code in {302, 303}
        ):
            # Successful logout: tell the browser to drop cached pages and site storage.
            response["Clear-Site-Data"] = '"cache", "cookies", "storage"'
        return response


class SharedStoreUnavailableMiddleware:
    """Fail closed, visibly, when the shared cache (Redis) is unreachable.

    Authentication rate limits live in that cache. Django's Redis backend raises
    on connection errors instead of ignoring them, so a protected request can
    never proceed without its rate-limit check. This middleware turns that error
    into a 503 page and an alertable log line rather than a generic 500.
    """

    def __init__(self, get_response: Handler) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        return self.get_response(request)

    def process_exception(self, request: HttpRequest, exception: Exception) -> HttpResponse | None:
        if not _STORE_ERRORS or not isinstance(exception, _STORE_ERRORS):
            return None
        import logging

        from .views import service_unavailable

        logging.getLogger("impactx.security").error(
            "Shared store unavailable; request refused",
            extra={"path": request.path[:200], "error_type": type(exception).__name__},
        )
        from apps.audit.models import EventType, Outcome
        from apps.audit.services import record

        record(
            EventType.STORE_UNAVAILABLE,
            Outcome.FAILURE,
            request=request,
            metadata={"path": request.path[:200]},
        )
        return service_unavailable(request)
