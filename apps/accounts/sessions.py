"""Session inventory and revocation (ADR-019).

Sessions are server-side database rows, so ending one deletes it and its cookie
stops working immediately. allauth's ``UserSession`` records the sessions created
at sign-in (IP, browser, start time). Sessions that predate tracking are found
by scanning the session table, so "end all" really ends all.

Users see an opaque handle (a keyed digest of the session key), never the key.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from allauth.usersessions.models import UserSession
from django.conf import settings
from django.contrib.sessions.models import Session
from django.http import HttpRequest
from django.utils import timezone

logger = logging.getLogger("impactx.security")

_HANDLE_KEY = hashlib.sha256(b"impactx-session-handle:" + settings.SECRET_KEY.encode()).digest()


def session_handle(session_key: str) -> str:
    return hmac.new(_HANDLE_KEY, session_key.encode(), hashlib.sha256).hexdigest()[:24]


def describe_user_agent(user_agent: str) -> str:
    """A coarse, human-readable label. Deliberately not a fingerprint."""
    ua = user_agent or ""
    browser = next(
        (
            name
            for token, name in (
                ("Edg/", "Edge"),
                ("OPR/", "Opera"),
                ("Chrome/", "Chrome"),
                ("Firefox/", "Firefox"),
                ("Safari/", "Safari"),
            )
            if token in ua
        ),
        "Unknown browser",
    )
    system = next(
        (
            name
            for token, name in (
                ("Android", "Android"),
                ("iPhone", "iPhone"),
                ("iPad", "iPad"),
                ("Windows", "Windows"),
                ("Mac OS X", "macOS"),
                ("Linux", "Linux"),
            )
            if token in ua
        ),
        "unknown device",
    )
    return f"{browser} on {system}"


@dataclass(frozen=True, slots=True)
class SessionView:
    handle: str
    started_at: datetime
    ip: str
    device: str
    is_current: bool


def list_sessions(request: HttpRequest) -> list[SessionView]:
    current = request.session.session_key
    sessions = UserSession.objects.purge_and_list(request.user)
    return sorted(
        (
            SessionView(
                handle=session_handle(s.session_key),
                started_at=s.created_at,
                ip=s.ip,
                device=describe_user_agent(s.user_agent),
                is_current=s.session_key == current,
            )
            for s in sessions
        ),
        key=lambda v: (not v.is_current, -v.started_at.timestamp()),
    )


def find_session(user: Any, handle: str) -> UserSession | None:
    for s in UserSession.objects.filter(user_id=user.pk):
        if hmac.compare_digest(session_handle(s.session_key), handle):
            return s
    return None


def _untracked_session_keys(user: Any, exclude: set[str]) -> list[str]:
    """Live DB sessions for this user that UserSession does not know about."""
    keys = []
    for row in Session.objects.filter(expire_date__gt=timezone.now()).iterator():
        if row.session_key in exclude:
            continue
        try:
            data = row.get_decoded()
        except Exception:  # a corrupt row must never break revocation of the others
            logger.debug("Skipping undecodable session row during revocation")
            continue
        if str(data.get("_auth_user_id")) == str(user.pk):
            keys.append(row.session_key)
    return keys


def end_sessions(user: Any, *, keep_session_key: str | None = None) -> int:
    """End every session of `user` except `keep_session_key`. Returns the count."""
    ended = 0
    tracked = set()
    for s in UserSession.objects.filter(user_id=user.pk):
        tracked.add(s.session_key)
        if s.session_key == keep_session_key:
            continue
        s.end()
        ended += 1
    exclude = tracked | ({keep_session_key} if keep_session_key else set())
    for key in _untracked_session_keys(user, exclude):
        Session.objects.filter(session_key=key).delete()
        ended += 1
    return ended
