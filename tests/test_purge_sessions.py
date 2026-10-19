"""purge_sessions: expired, active, missing and revoked sessions."""

from __future__ import annotations

from datetime import timedelta

import pytest
from allauth.usersessions.models import UserSession
from django.contrib.sessions.models import Session
from django.core.management import call_command
from django.test import Client
from django.utils import timezone

from apps.accounts.models import User
from apps.audit.models import AuditEvent, EventType

from .conftest import login

pytestmark = pytest.mark.django_db


def _signed_in(email: str) -> tuple[Client, str]:
    client = Client()
    login(client, email)
    key = client.session.session_key
    assert key
    return client, key


def test_purge_removes_only_expired_dead_and_stale(make_user):
    active_user = make_user("active@example.test")
    revoked_user = make_user("revoked@example.test")
    suspended_user = make_user("suspended@example.test")

    active_client, active_key = _signed_in(active_user.email)
    _, revoked_key = _signed_in(revoked_user.email)
    _, suspended_key = _signed_in(suspended_user.email)
    _, expired_key = _signed_in(make_user("expired@example.test").email)
    _, missing_key = _signed_in(make_user("missing@example.test").email)

    Session.objects.filter(session_key=expired_key).update(
        expire_date=timezone.now() - timedelta(minutes=1)
    )
    Session.objects.filter(session_key=missing_key).delete()  # tracking row left behind
    revoked_user.set_password("Changed-synthetic-pw-1")  # invalidates its session hash
    revoked_user.save()
    User.objects.filter(pk=suspended_user.pk).update(is_active=False)

    call_command("purge_sessions")

    remaining = set(Session.objects.values_list("session_key", flat=True))
    assert active_key in remaining
    for gone in (expired_key, missing_key, revoked_key, suspended_key):
        assert gone not in remaining
    assert set(UserSession.objects.values_list("session_key", flat=True)) == {active_key}
    assert active_client.get("/account/").status_code == 200, "active session untouched"
    event = AuditEvent.objects.get(event_type=EventType.SESSIONS_PURGED)
    assert event.metadata["expired"] == 1
    assert event.metadata["stale_records"] >= 1
    assert event.metadata["unusable"] == 2


def test_purge_is_idempotent(make_user):
    _signed_in(make_user("active@example.test").email)
    _, expired_key = _signed_in(make_user("expired@example.test").email)
    Session.objects.filter(session_key=expired_key).update(
        expire_date=timezone.now() - timedelta(minutes=1)
    )
    call_command("purge_sessions")
    before = (Session.objects.count(), UserSession.objects.count())
    call_command("purge_sessions")
    assert (Session.objects.count(), UserSession.objects.count()) == before
    second = AuditEvent.objects.filter(event_type=EventType.SESSIONS_PURGED).first()
    assert second is not None
    assert second.metadata == {"expired": 0, "stale_records": 0, "unusable": 0}


def test_dry_run_changes_nothing(make_user):
    _, expired_key = _signed_in(make_user("expired@example.test").email)
    Session.objects.filter(session_key=expired_key).update(
        expire_date=timezone.now() - timedelta(minutes=1)
    )
    sessions_before = Session.objects.count()
    call_command("purge_sessions", "--dry-run")
    assert Session.objects.count() == sessions_before
    assert not AuditEvent.objects.filter(event_type=EventType.SESSIONS_PURGED).exists()


def test_revoked_session_already_gone_is_cleaned_up(make_user):
    user = make_user()
    client, key = _signed_in(user.email)
    client.post("/account/logout/")  # allauth removes both the session and its record
    call_command("purge_sessions")
    assert not Session.objects.filter(session_key=key).exists()
    assert not UserSession.objects.filter(session_key=key).exists()
