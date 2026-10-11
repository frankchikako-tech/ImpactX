"""Proportionate suspicious-login detection (ADR-021).

Signals are derived only from our own audit trail. They are hints for the
account holder and administrators, never automatic access decisions:

* new_source_login: a successful sign-in from a network (IPv4 /24, IPv6 /48) not
  seen for this account in the last 90 days, when the account has prior history.
  An IP network does not identify a person or place; mobile carriers and VPNs
  change networks routinely, so this only prompts the user to check.
* repeated_failures: failed sign-ins against one identifier crossing a threshold
  within 15 minutes (fires once per crossing, not per attempt).
* repeated_mfa_failures: second-factor failures for one account crossing a
  threshold. The password was correct, so this is a strong compromise signal.

Client IPs come from allauth's resolver, which ignores X-Forwarded-For unless
ALLAUTH_TRUSTED_PROXY_COUNT says otherwise.
"""

from __future__ import annotations

import ipaddress
from datetime import timedelta
from typing import Any

from django.http import HttpRequest
from django.utils import timezone

from .models import AuditEvent, EventType, Outcome
from .services import record

HISTORY_DAYS = 90
FAILURE_WINDOW = timedelta(minutes=15)
FAILURE_THRESHOLD = 5
MFA_FAILURE_THRESHOLD = 3


def network_of(ip: str | None) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    prefix = 24 if addr.version == 4 else 48
    return ipaddress.ip_network(f"{addr}/{prefix}", strict=False)


def check_new_source(
    user: Any, login_event: AuditEvent | None, request: HttpRequest | None
) -> bool:
    if login_event is None:
        return False
    current = network_of(login_event.ip_address)
    if current is None:
        return False
    since = timezone.now() - timedelta(days=HISTORY_DAYS)
    previous = (
        AuditEvent.objects.filter(
            event_type=EventType.LOGIN_SUCCEEDED,
            target_public_id=user.public_id,
            occurred_at__gte=since,
        )
        .exclude(pk=login_event.pk)
        .values_list("ip_address", flat=True)[:500]
    )
    known = [network_of(ip) for ip in previous]
    if not known or current in known:
        return False  # first sign-in, or a familiar network
    record(
        EventType.NEW_SOURCE_LOGIN,
        Outcome.SUCCESS,
        request=request,
        target_type="user",
        target_public_id=user.public_id,
        metadata={"known_networks": len(set(known))},
    )
    from .notifications import notify

    notify(user, "new_source_login", request=request)
    return True


def check_repeated_failures(
    identifier_hash: str, request: HttpRequest | None, user: Any = None
) -> bool:
    since = timezone.now() - FAILURE_WINDOW
    recent = AuditEvent.objects.filter(
        event_type=EventType.LOGIN_FAILED,
        occurred_at__gte=since,
        metadata__identifier_hash=identifier_hash,
    )
    if recent.count() != FAILURE_THRESHOLD:
        return False
    sources = {network_of(ip) for ip in recent.values_list("ip_address", flat=True)}
    record(
        EventType.REPEATED_FAILURES,
        Outcome.FAILURE,
        request=request,
        target_type="user" if user is not None else "",
        target_public_id=getattr(user, "public_id", None),
        metadata={"identifier_hash": identifier_hash, "distinct_networks": len(sources)},
    )
    if user is not None:
        from .notifications import notify

        notify(user, "repeated_failures", request=request)
    return True


def check_repeated_mfa_failures(user: Any, *, request: HttpRequest | None) -> bool:
    since = timezone.now() - FAILURE_WINDOW
    count = AuditEvent.objects.filter(
        event_type=EventType.MFA_FAILED,
        target_public_id=user.public_id,
        occurred_at__gte=since,
    ).count()
    if count != MFA_FAILURE_THRESHOLD:
        return False
    record(
        EventType.REPEATED_MFA_FAILURES,
        Outcome.FAILURE,
        request=request,
        target_type="user",
        target_public_id=user.public_id,
    )
    from .notifications import notify

    notify(user, "repeated_mfa_failures", request=request)
    return True
