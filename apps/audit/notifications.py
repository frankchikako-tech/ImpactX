"""Security notifications to account holders (ADR-021).

Sent only when SECURITY_NOTIFICATIONS_ENABLED is true (an approved, configured
email channel exists), only to the account's verified primary address, and at
most once per kind per throttle window, so an attacker cannot use them to flood
someone's inbox. Messages never contain IP addresses, codes, keys or secrets.
Every outcome (sent, skipped, failed) is audited.
"""

from __future__ import annotations

import logging
from typing import Any

from allauth.account.models import EmailAddress
from django.conf import settings
from django.core.cache import cache
from django.http import HttpRequest
from django.utils import timezone

from .models import EventType, Outcome
from .services import record

logger = logging.getLogger("impactx.security")

# kind -> throttle window in seconds
KINDS: dict[str, int] = {
    "new_source_login": 60 * 60,
    "repeated_failures": 6 * 60 * 60,
    "repeated_mfa_failures": 60 * 60,
    "recovery_code_used": 0,  # always notify: it may mean the device was lost or stolen
    "mfa_reset": 0,
}


def notify(user: Any, kind: str, *, request: HttpRequest | None = None) -> bool:
    if kind not in KINDS:
        raise ValueError(f"Unknown notification kind: {kind}")
    base: dict[str, Any] = {
        "request": request,
        "target_type": "user",
        "target_public_id": getattr(user, "public_id", None),
    }
    if not settings.SECURITY_NOTIFICATIONS_ENABLED:
        record(
            EventType.NOTIFICATION_SKIPPED,
            Outcome.FAILURE,
            metadata={"kind": kind, "reason": "channel_not_configured"},
            **base,
        )
        return False
    address = EmailAddress.objects.filter(user=user, primary=True, verified=True).first()
    if address is None:
        record(
            EventType.NOTIFICATION_SKIPPED,
            Outcome.FAILURE,
            metadata={"kind": kind, "reason": "no_verified_address"},
            **base,
        )
        return False
    window = KINDS[kind]
    if window and not cache.add(f"impactx:notify:{kind}:{user.pk}", 1, timeout=window):
        record(
            EventType.NOTIFICATION_SKIPPED,
            Outcome.FAILURE,
            metadata={"kind": kind, "reason": "throttled"},
            **base,
        )
        return False
    try:
        from allauth.account.adapter import get_adapter

        get_adapter().send_mail(
            f"security/email/{kind}",
            address.email,
            {"user": user, "occurred_at": timezone.now()},
        )
    except Exception:
        logger.exception("Security notification failed", extra={"kind": kind})
        record(EventType.NOTIFICATION_FAILED, Outcome.FAILURE, metadata={"kind": kind}, **base)
        return False
    record(EventType.NOTIFICATION_SENT, Outcome.SUCCESS, metadata={"kind": kind}, **base)
    return True
