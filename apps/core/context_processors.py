from typing import Any

from django.conf import settings
from django.http import HttpRequest


def site(request: HttpRequest) -> dict[str, Any]:
    """Non-sensitive, template-safe site metadata only."""
    return {
        "SITE_NAME": settings.SITE_NAME,
        "ENVIRONMENT": settings.ENVIRONMENT,
        "SIGNUP_ENABLED": settings.SIGNUP_ENABLED,
        "request_id": getattr(request, "request_id", ""),
    }
