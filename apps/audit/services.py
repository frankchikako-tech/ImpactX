"""The only supported way to write audit events.

Never pass passwords, tokens, reset keys, confirmation keys, cookies, full form
submissions or free-text user content as metadata. Metadata is redacted and
size-capped as a safety net, not as permission to pass sensitive values.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from typing import Any
from uuid import UUID

from django.conf import settings
from django.db import DatabaseError, transaction
from django.http import HttpRequest

from apps.core.logging import redact_value
from apps.core.middleware import request_id_var

from .models import AuditEvent, EventType, Outcome

logger = logging.getLogger("impactx.audit")

MAX_METADATA_BYTES = 2048


def identifier_hash(identifier: str) -> str:
    """Keyed, non-reversible fingerprint of an identifier (e.g. an attempted email).

    Lets analysts correlate repeated attempts against one identifier without
    storing the raw value, which may be a typo, someone else's address, or even a
    password typed into the wrong field.
    """
    normalised = identifier.strip().lower().encode()
    key = hashlib.sha256(b"impactx-audit-identifier:" + settings.SECRET_KEY.encode()).digest()
    return hmac.new(key, normalised, hashlib.sha256).hexdigest()[:32]


def _client_ip(request: HttpRequest | None) -> str | None:
    if request is None:
        return None
    try:
        from allauth.account.adapter import get_adapter

        return str(get_adapter().get_client_ip(request))
    except Exception:  # never let IP resolution break auditing
        return request.META.get("REMOTE_ADDR") or None


def _clean_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    cleaned = redact_value(None, dict(metadata or {}))
    encoded = json.dumps(cleaned, default=str)
    if len(encoded.encode()) > MAX_METADATA_BYTES:
        return {"truncated": True}
    result: dict[str, Any] = json.loads(encoded)
    return result


def record(
    event_type: EventType,
    outcome: Outcome,
    *,
    request: HttpRequest | None = None,
    actor_public_id: UUID | None = None,
    target_type: str = "",
    target_public_id: UUID | None = None,
    metadata: dict[str, Any] | None = None,
) -> AuditEvent | None:
    """Persist an audit event and mirror it to the structured log.

    Writes in its own savepoint so a failed audit insert cannot poison the
    caller's transaction. If the database write fails, the event still reaches
    the log stream and the failure itself is logged at ERROR.
    """
    if actor_public_id is None and request is not None:
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            actor_public_id = user.public_id
    event = AuditEvent(
        event_type=event_type,
        outcome=outcome,
        actor_public_id=actor_public_id,
        target_type=target_type,
        target_public_id=target_public_id,
        request_id=request_id_var.get() if request_id_var.get() != "-" else "",
        ip_address=_client_ip(request),
        metadata=_clean_metadata(metadata),
    )
    log_extra = {
        "audit_event": event.event_type,
        "audit_outcome": event.outcome,
        "actor": str(actor_public_id) if actor_public_id else None,
        "target_type": target_type or None,
        "target": str(target_public_id) if target_public_id else None,
    }
    try:
        with transaction.atomic():
            event.save()
    except DatabaseError:
        logger.exception("Audit event could not be persisted", extra=log_extra)
        return None
    logger.info("audit", extra=log_extra)
    return event
