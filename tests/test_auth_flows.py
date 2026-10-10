"""Authentication flows: registration flag, verification, login, logout,
password reset and change, enumeration resistance, sessions and redirects."""

from __future__ import annotations

from datetime import timedelta
from unittest import mock

import pytest
from allauth.account.models import EmailAddress
from django.contrib.auth.tokens import PasswordResetTokenGenerator
from django.contrib.sessions.models import Session
from django.core import mail
from django.test import Client, override_settings

from apps.access.models import RoleAssignment
from apps.access.roles import Role
from apps.accounts.models import User
from apps.audit.models import AuditEvent, EventType

from .conftest import PASSWORD, is_logged_in, last_email_link, login, normalise

pytestmark = pytest.mark.django_db

NEW_PASSWORD = "another-Synthetic-passw0rd"
SIGNUP = {"email": "new.founder@example.test", "password1": PASSWORD, "password2": PASSWORD}


# ------------------------------------------------------------------ registration


def test_signup_is_closed_by_default(client):
    response = client.get("/account/signup/")
    assert response.status_code == 200
    assert b"Registration is not open yet" in response.content
    assert b'name="password1"' not in response.content


def test_signup_post_is_refused_and_audited_when_closed(client):
    client.post("/account/signup/", SIGNUP)
    assert not User.objects.filter(email=SIGNUP["email"]).exists()
    assert AuditEvent.objects.filter(event_type=EventType.SIGNUP_BLOCKED).exists()


def test_login_page_hides_signup_link_when_closed(client):
    assert b"Create an account" not in client.get("/account/login/").content


@override_settings(SIGNUP_ENABLED=True)
def test_signup_works_only_when_enabled_and_requires_verification(client):
    response = client.post("/account/signup/", SIGNUP)
    user = User.objects.get(email=SIGNUP["email"])
    assert response.status_code == 302
    assert not is_logged_in(client), "unverified accounts must not be signed in"
    assert not EmailAddress.objects.get(user=user).verified
    assert len(mail.outbox) == 1
    assert set(RoleAssignment.objects.filter(user=user).values_list("role", flat=True)) == {
        Role.FOUNDER
    }
    assert AuditEvent.objects.filter(
        event_type=EventType.SIGNUP, target_public_id=user.public_id
    ).exists()


@override_settings(SIGNUP_ENABLED=True)
def test_signup_cannot_request_privileges(client):
    client.post(
        "/account/signup/",
        {**SIGNUP, "is_staff": "on", "is_superuser": "on", "role": "administrator"},
    )
    user = User.objects.get(email=SIGNUP["email"])
    assert not user.is_staff
    assert not user.is_superuser
    assert list(RoleAssignment.objects.filter(user=user).values_list("role", flat=True)) == [
        Role.FOUNDER
    ]


@override_settings(SIGNUP_ENABLED=True)
def test_signup_does_not_reveal_existing_accounts(client, make_user):
    make_user("taken@example.test")
    existing = client.post("/account/signup/", {**SIGNUP, "email": "taken@example.test"})
    fresh = Client().post("/account/signup/", SIGNUP)
    assert existing.status_code == fresh.status_code == 302
    assert existing["Location"] == fresh["Location"]


# ------------------------------------------------------------------ verification


def test_unverified_user_cannot_sign_in(client, make_user):
    make_user("unverified@example.test", verified=False)
    response = login(client, "unverified@example.test")
    assert not is_logged_in(client)
    assert response.status_code == 302
    assert "confirm-email" in response["Location"]


def test_email_verification_link_verifies_and_tampered_key_does_not(client, make_user):
    user = make_user("unverified@example.test", verified=False)
    login(client, "unverified@example.test")  # triggers a verification email
    link = last_email_link(r"/account/confirm-email/[^\s]+/")
    tampered = link.rstrip("/")[:-4] + "abcd/"
    client.post(tampered)
    assert not EmailAddress.objects.get(user=user).verified

    client.post(link)
    assert EmailAddress.objects.get(user=user).verified
    assert AuditEvent.objects.filter(
        event_type=EventType.EMAIL_CONFIRMED, target_public_id=user.public_id
    ).exists()


# ------------------------------------------------------------------------ login


def test_login_succeeds_and_rotates_session_key(client, make_user):
    make_user()
    session = client.session
    session["pre_login"] = True
    session.save()
    old_key = session.session_key

    response = login(client, "founder@example.test")
    assert response.status_code == 302
    assert response["Location"] == "/account/"
    assert is_logged_in(client)
    assert client.session.session_key != old_key, "session fixation: key must rotate"
    assert not Session.objects.filter(session_key=old_key).exists()


def test_login_session_ends_with_browser(client, make_user):
    make_user()
    login(client, "founder@example.test")
    assert client.session.get_expire_at_browser_close()


def test_login_requires_csrf_token(make_user):
    make_user()
    strict = Client(enforce_csrf_checks=True)
    response = login(strict, "founder@example.test")
    assert response.status_code == 403
    assert not is_logged_in(strict)


@pytest.mark.parametrize(
    "next_url",
    [
        "https://evil.example.test/",
        "//evil.example.test/",
        "/\\evil.example.test/",
        "https://testserver/account/profile/",
        "javascript:alert(1)",
    ],
)
def test_login_ignores_unsafe_redirects(client, make_user, next_url):
    make_user()
    response = client.post(
        "/account/login/",
        {"login": "founder@example.test", "password": PASSWORD, "next": next_url},
    )
    assert response.status_code == 302
    assert response["Location"] == "/account/"


def test_login_follows_safe_local_redirect(client, make_user):
    make_user()
    response = client.post(
        "/account/login/",
        {"login": "founder@example.test", "password": PASSWORD, "next": "/account/profile/"},
    )
    assert response["Location"] == "/account/profile/"


def test_login_failure_does_not_reveal_whether_account_exists(client, make_user):
    make_user("real@example.test")
    known = login(client, "real@example.test", "wrong-password-123")
    unknown = login(Client(), "nobody@example.test", "wrong-password-123")
    assert known.status_code == unknown.status_code == 200
    known_html = normalise(known.content).replace("real@example.test", "X")
    unknown_html = normalise(unknown.content).replace("nobody@example.test", "X")
    assert known_html == unknown_html


def test_logout_requires_post(client, make_user):
    make_user()
    login(client, "founder@example.test")
    client.get("/account/logout/")
    assert is_logged_in(client), "GET must not log out (CSRF)"
    client.post("/account/logout/")
    assert not is_logged_in(client)


def test_suspended_user_cannot_sign_in(client, make_user):
    make_user("suspended@example.test", is_active=False)
    login(client, "suspended@example.test")
    assert not is_logged_in(client)


def test_suspension_ends_existing_sessions(client, make_user):
    user = make_user()
    login(client, "founder@example.test")
    assert client.get("/account/").status_code == 200
    User.objects.filter(pk=user.pk).update(is_active=False)
    response = client.get("/account/")
    assert response.status_code == 302
    assert response["Location"].startswith("/account/login/")


# -------------------------------------------------------------- password reset


def _request_reset(client, email):
    return client.post("/account/password/reset/", {"email": email})


def test_password_reset_does_not_reveal_whether_account_exists(client, make_user):
    make_user("real@example.test")
    known = _request_reset(client, "real@example.test")
    unknown = _request_reset(Client(), "nobody@example.test")
    assert known.status_code == unknown.status_code == 302
    assert known["Location"] == unknown["Location"]
    # Only the real account receives mail; unknown addresses are not emailed at all.
    assert [m.to for m in mail.outbox] == [["real@example.test"]]


def _reset_link(client, make_user):
    make_user("real@example.test")
    _request_reset(client, "real@example.test")
    return last_email_link(r"/account/password/reset/key/[^\s]+/")


def _complete_reset(client, link, password=NEW_PASSWORD):
    response = client.get(link, follow=True)
    form_url = response.redirect_chain[-1][0] if response.redirect_chain else link
    return client.post(form_url, {"password1": password, "password2": password})


def test_password_reset_token_is_single_use(client, make_user):
    link = _reset_link(client, make_user)
    done = _complete_reset(client, link)
    assert done.status_code == 302
    assert User.objects.get(email="real@example.test").check_password(NEW_PASSWORD)
    assert AuditEvent.objects.filter(event_type=EventType.PASSWORD_RESET_COMPLETED).exists()

    reuse = Client().get(link, follow=True)
    assert b"Bad Token" in reuse.content
    _complete_reset(Client(), link, "yet-another-Passw0rd-x")
    assert User.objects.get(email="real@example.test").check_password(NEW_PASSWORD)


def test_password_reset_token_expires_after_one_hour(client, make_user):
    link = _reset_link(client, make_user)
    real_now = PasswordResetTokenGenerator._now

    def later(self):
        return real_now(self) + timedelta(hours=1, minutes=1)

    with mock.patch.object(PasswordResetTokenGenerator, "_now", later):
        expired = Client().get(link, follow=True)
        assert b"Bad Token" in expired.content
        _complete_reset(client, link)
    assert User.objects.get(email="real@example.test").check_password(PASSWORD)
    # Positive control: the same link still works inside the one-hour window.
    assert b"Bad Token" not in Client().get(link, follow=True).content


def test_password_reset_request_is_audited_without_secrets(client, make_user):
    link = _reset_link(client, make_user)
    key = link.rstrip("/").rsplit("/", 1)[-1]
    event = AuditEvent.objects.get(event_type=EventType.PASSWORD_RESET_REQUESTED)
    assert key not in str(event.metadata)
    assert "real@example.test" not in str(event.metadata)


# ------------------------------------------------------------- password change


def test_password_change_requires_current_password(client, make_user):
    make_user()
    login(client, "founder@example.test")
    client.post(
        "/account/password/change/",
        {"oldpassword": "not-my-password", "password1": NEW_PASSWORD, "password2": NEW_PASSWORD},
    )
    assert User.objects.get(email="founder@example.test").check_password(PASSWORD)


def test_password_change_invalidates_other_sessions(client, make_user):
    make_user()
    other_device = Client()
    login(other_device, "founder@example.test")
    login(client, "founder@example.test")

    client.post(
        "/account/password/change/",
        {"oldpassword": PASSWORD, "password1": NEW_PASSWORD, "password2": NEW_PASSWORD},
    )
    assert User.objects.get(email="founder@example.test").check_password(NEW_PASSWORD)
    assert client.get("/account/").status_code == 200, "current session stays signed in"
    assert other_device.get("/account/").status_code == 302, "other sessions are ended"
    assert AuditEvent.objects.filter(event_type=EventType.PASSWORD_CHANGED).exists()


def test_weak_passwords_rejected_on_change(client, make_user):
    make_user()
    login(client, "founder@example.test")
    client.post(
        "/account/password/change/",
        {"oldpassword": PASSWORD, "password1": "password123", "password2": "password123"},
    )
    assert User.objects.get(email="founder@example.test").check_password(PASSWORD)


def test_long_passphrases_work_end_to_end(client, make_user):
    long_password = "a long synthetic passphrase that is " + "x" * 80
    make_user("long@example.test", password=long_password)
    login(client, "long@example.test", long_password)
    assert is_logged_in(client)


def test_email_change_requires_recent_reauthentication(make_user):
    user = make_user()
    client = Client()
    client.force_login(user)  # no recorded password entry in this session
    response = client.post("/account/email/", {"action_add": "", "email": "new@example.test"})
    assert response.status_code == 302
    assert "/account/reauthenticate/" in response["Location"]
    assert not EmailAddress.objects.filter(email="new@example.test").exists()


def test_user_is_notified_by_email_after_password_change(client, make_user):
    make_user()
    login(client, "founder@example.test")
    mail.outbox.clear()
    client.post(
        "/account/password/change/",
        {"oldpassword": PASSWORD, "password1": NEW_PASSWORD, "password2": NEW_PASSWORD},
    )
    assert len(mail.outbox) == 1
    assert mail.outbox[0].to == ["founder@example.test"]
    assert NEW_PASSWORD not in mail.outbox[0].body


def test_password_inputs_are_masked(client):
    html = client.get("/account/login/").content.decode()
    assert 'type="password"' in html
    assert 'autocomplete="current-password"' in html


def test_logout_clears_site_data(client, make_user):
    make_user()
    login(client, "founder@example.test")
    response = client.post("/account/logout/")
    assert response.status_code == 302
    assert response["Clear-Site-Data"] == '"cache", "cookies", "storage"'


def test_only_session_and_csrf_cookies_are_set(client, make_user):
    make_user()
    client.get("/account/login/")
    login(client, "founder@example.test")
    client.post("/account/profile/", {"full_name": "Synthetic Person", "preferred_name": ""})
    assert set(client.cookies.keys()) <= {"sessionid", "csrftoken"}, client.cookies.keys()


def test_every_signed_in_page_offers_sign_out(make_user):
    from apps.access.roles import Role

    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    client = Client()
    login(client, admin.email)
    for url in ("/account/", "/account/profile/", "/staff/users/", "/staff/audit/"):
        assert b'action="/account/logout/"' in client.get(url).content, url
