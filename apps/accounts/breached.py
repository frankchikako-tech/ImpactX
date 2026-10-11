"""Breached-password check (ASVS 5.0.0 V6.2.12), ADR-020.

Backend "hibp": Have I Been Pwned "Pwned Passwords" range API with k-anonymity.
Only the first 5 hex characters of the password's SHA-1 leave the server; the
comparison of the remaining 35 happens locally. "Add-Padding" makes every
response a similar size, so an observer cannot infer the result.

Disabled by default ("off"): enabling it sends requests to a third party and is
gated on decision D11. It is a validator in AUTH_PASSWORD_VALIDATORS, so
registration, password change, password reset and bootstrap_administrator all
apply it identically.

Failure policy: if the service is unreachable, slow (> BREACHED_PASSWORD_TIMEOUT)
or our global lookup cap is reached, the check is skipped (fail open) and an
audit event is recorded. Every other password rule still applies, so the policy
is never weaker than without this validator. Passwords, hashes and prefixes are
never logged.
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
import urllib.request
from typing import Any

from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured, ValidationError

from apps.audit.models import EventType, Outcome
from apps.audit.services import record

logger = logging.getLogger("impactx.security")

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"
_PREFIX = re.compile(r"^[0-9A-F]{5}$")
MODE_OFF = "off"
MODE_HIBP = "hibp"
MODES = frozenset({MODE_OFF, MODE_HIBP})


class BreachCheckUnavailableError(Exception):
    """The breach service could not be consulted. Never contains password data."""


def _fetch_range(prefix: str) -> str:
    """GET the hash suffixes for a 5-char prefix. Isolated for tests."""
    if not _PREFIX.match(prefix):
        raise ValueError("invalid prefix")
    request = urllib.request.Request(  # noqa: S310 - fixed https URL, validated prefix
        HIBP_RANGE_URL + prefix,
        headers={"Add-Padding": "true", "User-Agent": "ImpactX-password-check"},
    )
    try:
        with urllib.request.urlopen(  # noqa: S310 - fixed https URL
            request, timeout=settings.BREACHED_PASSWORD_TIMEOUT
        ) as response:
            body: bytes = response.read(2_000_000)
    except Exception as exc:  # network, TLS, HTTP and timeout errors alike
        raise BreachCheckUnavailableError(type(exc).__name__) from None
    return body.decode("ascii", errors="replace")


def _within_global_cap() -> bool:
    """Cap outbound lookups so abuse of password forms cannot hammer the API."""
    bucket = f"impactx:hibp:lookups:{int(time.time() // 60)}"
    cache.add(bucket, 0, timeout=120)
    try:
        count = cache.incr(bucket)
    except ValueError:
        return False
    return count <= settings.BREACHED_PASSWORD_MAX_LOOKUPS_PER_MINUTE


def breach_count(password: str) -> int:
    """Times the password appears in known breaches (0 = not found)."""
    # SHA-1 is mandated by the HIBP protocol; it is not used as a password hash.
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # noqa: S324
    prefix, suffix = digest[:5], digest[5:]
    if not _within_global_cap():
        raise BreachCheckUnavailableError("lookup cap reached")
    for line in _fetch_range(prefix).splitlines():
        candidate, _, count = line.strip().partition(":")
        if candidate == suffix:
            try:
                return int(count)  # padding entries have a count of 0
            except ValueError:
                return 0
    return 0


class BreachedPasswordValidator:
    def __init__(self) -> None:
        if settings.BREACHED_PASSWORD_CHECK not in MODES:
            raise ImproperlyConfigured("IMPACTX_BREACHED_PASSWORD_CHECK must be 'off' or 'hibp'.")

    def validate(self, password: str, user: Any = None) -> None:
        if settings.BREACHED_PASSWORD_CHECK == MODE_OFF:
            return
        try:
            found = breach_count(password)
        except BreachCheckUnavailableError as exc:
            logger.warning("Breached-password check skipped", extra={"reason": str(exc)})
            record(
                EventType.BREACH_CHECK_UNAVAILABLE,
                Outcome.FAILURE,
                metadata={"reason": str(exc)[:60]},
            )
            return
        if found > 0:
            record(EventType.BREACHED_PASSWORD_REJECTED, Outcome.DENIED)
            raise ValidationError(
                "This password has appeared in a known data breach. Please choose a different one.",
                code="password_breached",
            )

    def get_help_text(self) -> str:
        if settings.BREACHED_PASSWORD_CHECK == MODE_OFF:
            return ""
        return "Your password can't be one that has appeared in a known data breach."
