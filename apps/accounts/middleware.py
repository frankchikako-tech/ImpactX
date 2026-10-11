"""Server-side idle timeout and absolute session lifetime (ADR-019).

* Idle: a signed-in session unused for SESSION_IDLE_TIMEOUT seconds (or
  PRIVILEGED_SESSION_IDLE_TIMEOUT for staff/administrators) is ended on its next
  request. The last-activity time is written at most once a minute.
* Absolute: a session older than SESSION_COOKIE_AGE since sign-in is ended even
  if active. (Activity renews the database expiry, so Django alone would let an
  active session live forever.)

Expiry is decided on the server; no browser timer is trusted.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.urls import reverse

from apps.audit.models import EventType, Outcome
from apps.audit.services import record

Handler = Callable[[HttpRequest], HttpResponse]

LAST_ACTIVITY_KEY = "_impactx_last_activity"
STARTED_KEY = "_impactx_session_started"
WRITE_INTERVAL = 60


def idle_timeout_for(user: object) -> int:
    from apps.access.policy import holds_privileged_role

    if holds_privileged_role(user):
        return int(settings.PRIVILEGED_SESSION_IDLE_TIMEOUT)
    return int(settings.SESSION_IDLE_TIMEOUT)


class IdleTimeoutMiddleware:
    def __init__(self, get_response: Handler) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        user = getattr(request, "user", None)
        if user is None or not user.is_authenticated:
            return self.get_response(request)

        now = time.time()
        session = request.session
        started = session.get(STARTED_KEY)
        last = session.get(LAST_ACTIVITY_KEY)
        timeout = idle_timeout_for(user)

        reason = None
        if started is not None and now - float(started) > settings.SESSION_COOKIE_AGE:
            reason = "absolute"
        elif timeout and last is not None and now - float(last) > timeout:
            reason = "idle"
        if reason:
            return self._expire(request, reason)

        if started is None:
            session[STARTED_KEY] = now
        if last is None or now - float(last) > WRITE_INTERVAL:
            session[LAST_ACTIVITY_KEY] = now
        return self.get_response(request)

    def _expire(self, request: HttpRequest, reason: str) -> HttpResponse:
        record(
            EventType.SESSION_IDLE_EXPIRED,
            Outcome.SUCCESS,
            request=request,
            target_type="user",
            target_public_id=getattr(request.user, "public_id", None),
            metadata={"reason": reason},
        )
        logout(request)
        messages.info(request, "You were signed out after a period of inactivity.")
        login_url = reverse("account_login")
        if request.method == "GET":
            return HttpResponseRedirect(f"{login_url}?{urlencode({'next': request.path})}")
        return HttpResponseRedirect(login_url)
