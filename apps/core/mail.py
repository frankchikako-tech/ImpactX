"""Email backend for the explicit "email disabled" mode (ADR-023).

Selected only when IMPACTX_EMAIL_DISABLED=true in production. It never drops a
message silently: any send raises EmailDeliveryDisabledError, which
EmailAvailabilityMiddleware turns into an audited 503 with a clear message.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from django.core.mail.backends.base import BaseEmailBackend


class EmailDeliveryDisabledError(RuntimeError):
    """Email was requested while IMPACTX_EMAIL_DISABLED is set."""


class DisabledEmailBackend(BaseEmailBackend):
    def send_messages(self, email_messages: Sequence[Any]) -> int:
        if not email_messages:
            return 0
        raise EmailDeliveryDisabledError(
            "Email delivery is disabled (IMPACTX_EMAIL_DISABLED=true); message not sent."
        )
