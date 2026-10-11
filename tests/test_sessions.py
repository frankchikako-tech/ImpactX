"""Session visibility, revocation, idle timeout and absolute lifetime."""

from __future__ import annotations

import time

import pytest
from allauth.usersessions.models import UserSession
from django.contrib.sessions.models import Session
from django.test import Client

from apps.access.roles import Role
from apps.accounts.middleware import LAST_ACTIVITY_KEY, STARTED_KEY
from apps.accounts.sessions import describe_user_agent, session_handle
from apps.audit.models import AuditEvent, EventType

from .conftest import PASSWORD, is_logged_in, login

pytestmark = pytest.mark.django_db

UA_CHROME = "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/141.0 Safari/537.36"
UA_PHONE = "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/141.0 Mobile Safari/537.36"


def _sessions_for(user) -> int:
    return sum(
        1
        for row in Session.objects.all()
        if str(row.get_decoded().get("_auth_user_id")) == str(user.pk)
    )


def _key(client: Client) -> str:
    key = client.session.session_key
    assert key, "client has no session"
    return key


def _set_session(client: Client, **values: float) -> None:
    session = client.session
    for key, value in values.items():
        session[key] = value
    session.save()


# ------------------------------------------------------------- visibility


def test_sign_in_is_tracked_and_listed_without_raw_keys(make_user):
    user = make_user()
    laptop = Client(HTTP_USER_AGENT=UA_CHROME)
    login(laptop, user.email)
    phone = Client(HTTP_USER_AGENT=UA_PHONE)
    login(phone, user.email)
    assert UserSession.objects.filter(user=user).count() == 2

    html = laptop.get("/account/sessions/").content.decode()
    assert "Chrome on Windows" in html
    assert "Chrome on Android" in html
    assert "This device" in html
    for row in UserSession.objects.filter(user=user):
        assert row.session_key not in html, "raw session keys must never be shown"
        assert session_handle(row.session_key) in html


def test_device_labels_are_coarse():
    assert describe_user_agent(UA_CHROME) == "Chrome on Windows"
    assert describe_user_agent("") == "Unknown browser on unknown device"


# -------------------------------------------------------------- revocation


def test_user_ends_one_other_session(make_user):
    user = make_user()
    laptop, phone = Client(HTTP_USER_AGENT=UA_CHROME), Client(HTTP_USER_AGENT=UA_PHONE)
    login(laptop, user.email)
    login(phone, user.email)
    phone_key = _key(phone)
    response = laptop.post(f"/account/sessions/{session_handle(phone_key)}/end/")
    assert response.status_code == 302
    assert phone.get("/account/").status_code == 302, "phone session no longer works"
    assert laptop.get("/account/").status_code == 200
    assert AuditEvent.objects.filter(event_type=EventType.SESSION_REVOKED).exists()


def test_ending_the_current_session_signs_out(make_user):
    user = make_user()
    client = Client()
    login(client, user.email)
    client.post(f"/account/sessions/{session_handle(_key(client))}/end/")
    assert not is_logged_in(client)


def test_cannot_end_another_users_session(make_user):
    alice = make_user("alice@example.test")
    bob = make_user("bob@example.test")
    alice_client, bob_client = Client(), Client()
    login(alice_client, alice.email)
    login(bob_client, bob.email)
    handle = session_handle(_key(bob_client))
    assert alice_client.post(f"/account/sessions/{handle}/end/").status_code == 404
    assert bob_client.get("/account/").status_code == 200


def test_end_other_sessions_includes_untracked_ones(make_user):
    user = make_user()
    current, tracked = Client(), Client()
    login(current, user.email)
    login(tracked, user.email)
    untracked = Client()
    untracked.force_login(user)  # bypasses allauth's tracking, like pre-2b sessions
    assert _sessions_for(user) == 3
    current.post("/account/sessions/end-others/")
    assert tracked.get("/account/").status_code == 302
    assert untracked.get("/account/").status_code == 302
    assert current.get("/account/").status_code == 200
    assert _sessions_for(user) == 1
    event = AuditEvent.objects.get(event_type=EventType.SESSIONS_REVOKED_OTHERS)
    assert event.metadata["count"] == 2


def test_session_actions_need_fresh_authentication(make_user):
    user = make_user()
    client = Client()
    client.force_login(user)  # no recorded password entry
    response = client.post("/account/sessions/end-others/")
    assert response.status_code == 302
    assert response["Location"].startswith("/account/reauthenticate/")


def test_session_actions_need_fresh_mfa_for_mfa_users(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    client = Client()
    login(client, admin.email)
    session = client.session
    for record in session["account_authentication_methods"]:
        record["at"] -= 600
    session.save()
    response = client.post("/account/sessions/end-others/")
    assert response["Location"].startswith("/account/2fa/reauthenticate/")


def test_session_endpoints_require_csrf(make_user):
    user = make_user()
    strict = Client(enforce_csrf_checks=True)
    strict.force_login(user)
    assert strict.post("/account/sessions/end-others/").status_code == 403


def test_admin_ends_all_sessions_of_a_user(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    target = make_user("target@example.test")
    target_client = Client()
    login(target_client, target.email)
    admin_client = Client()
    login(admin_client, admin.email)
    admin_client.post(f"/staff/users/{target.public_id}/sessions/revoke/")
    assert target_client.get("/account/").status_code == 302
    assert _sessions_for(target) == 0
    target.refresh_from_db()
    assert target.is_active, "ending sessions is not a suspension"


def test_suspension_deletes_sessions(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    target = make_user("target@example.test")
    login(Client(), target.email)
    admin_client = Client()
    login(admin_client, admin.email)
    admin_client.post(f"/staff/users/{target.public_id}/suspend/")
    assert _sessions_for(target) == 0


def test_password_change_revokes_other_sessions(make_user):
    user = make_user()
    other, current = Client(), Client()
    login(other, user.email)
    login(current, user.email)
    current.post(
        "/account/password/change/",
        {
            "oldpassword": PASSWORD,
            "password1": "New-synthetic-pw-123",
            "password2": "New-synthetic-pw-123",
        },
    )
    assert other.get("/account/").status_code == 302
    assert current.get("/account/").status_code == 200


# ------------------------------------------------------------ idle timeout


def test_idle_session_is_ended_on_the_server(make_user):
    user = make_user()
    client = Client()
    login(client, user.email)
    _set_session(client, **{LAST_ACTIVITY_KEY: time.time() - 31 * 60})
    response = client.get("/account/profile/")
    assert response.status_code == 302
    assert response["Location"] == "/account/login/?next=%2Faccount%2Fprofile%2F"
    assert not is_logged_in(client)
    assert AuditEvent.objects.filter(
        event_type=EventType.SESSION_IDLE_EXPIRED, metadata__reason="idle"
    ).exists()


def test_activity_within_the_window_keeps_the_session(make_user):
    user = make_user()
    client = Client()
    login(client, user.email)
    _set_session(client, **{LAST_ACTIVITY_KEY: time.time() - 29 * 60})
    assert client.get("/account/").status_code == 200
    assert time.time() - client.session[LAST_ACTIVITY_KEY] < 5, "activity renews the clock"


def test_privileged_sessions_have_a_shorter_idle_window(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    client = Client()
    login(client, admin.email)
    _set_session(client, **{LAST_ACTIVITY_KEY: time.time() - 16 * 60})
    assert client.get("/account/").status_code == 302
    assert not is_logged_in(client)


def test_idle_expiry_on_post_performs_no_action(make_user):
    user = make_user()
    client = Client()
    login(client, user.email)
    _set_session(client, **{LAST_ACTIVITY_KEY: time.time() - 40 * 60})
    response = client.post("/account/profile/", {"full_name": "Should Not Save"})
    assert response["Location"] == "/account/login/"
    user.refresh_from_db()
    assert user.full_name == ""


def test_absolute_lifetime_ends_active_sessions(make_user):
    user = make_user()
    client = Client()
    login(client, user.email)
    _set_session(client, **{STARTED_KEY: time.time() - 13 * 60 * 60})
    assert client.get("/account/").status_code == 302
    assert AuditEvent.objects.filter(
        event_type=EventType.SESSION_IDLE_EXPIRED, metadata__reason="absolute"
    ).exists()


def test_last_activity_is_not_written_on_every_request(make_user):
    user = make_user()
    client = Client()
    login(client, user.email)
    stamp = time.time() - 10
    _set_session(client, **{LAST_ACTIVITY_KEY: stamp})
    client.get("/account/")
    assert client.session[LAST_ACTIVITY_KEY] == stamp, "throttled to once a minute"
