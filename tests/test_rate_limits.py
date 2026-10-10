"""Authentication rate limits and fail-closed behaviour of the shared store.

Limits under test are the configured ones in config/settings/base.py
(ACCOUNT_RATE_LIMITS). The cache is cleared between tests (conftest), so
counts are deterministic.
"""

from __future__ import annotations

from unittest import mock

import pytest
from allauth.core.internal import ratelimit as allauth_ratelimit
from django.test import Client, override_settings
from redis.exceptions import ConnectionError as RedisConnectionError

from apps.audit.models import AuditEvent, EventType

from .conftest import PASSWORD, is_logged_in, login

pytestmark = pytest.mark.django_db


LOCKED = b"Too many failed login attempts"


def _fail(email: str, ip: str, **headers: str):
    return login(Client(), email, "wrong-password-123", REMOTE_ADDR=ip, **headers)


def _locked(response) -> bool:
    # allauth enforces login_failed limits as a generic form error (HTTP 200).
    return response.status_code == 200 and LOCKED in response.content


def test_failed_logins_are_limited_per_account_across_ips(make_user):
    make_user("target@example.test")
    for i in range(8):
        assert not _locked(_fail("target@example.test", f"198.51.100.{i + 1}"))
    assert _locked(_fail("target@example.test", "198.51.100.200"))
    assert AuditEvent.objects.filter(event_type=EventType.RATE_LIMITED).exists()


def test_unknown_accounts_are_limited_identically(db):
    """The lockout applies to any identifier, so it cannot reveal which exist."""
    for i in range(8):
        _fail("nobody@example.test", f"198.51.100.{i + 1}")
    assert _locked(_fail("nobody@example.test", "198.51.100.200"))


def test_correct_password_is_also_refused_once_account_limit_is_hit(make_user):
    make_user("target@example.test")
    for i in range(8):
        _fail("target@example.test", f"198.51.100.{i + 1}")
    client = Client()
    response = login(client, "target@example.test", PASSWORD, REMOTE_ADDR="203.0.113.9")
    assert _locked(response)
    assert not is_logged_in(client)


def test_failed_logins_are_limited_per_ip_across_accounts(make_user):
    for i in range(10):
        assert not _locked(_fail(f"user{i}@example.test", "203.0.113.50"))
    assert _locked(_fail("another@example.test", "203.0.113.50"))


def test_spoofed_forwarded_for_header_does_not_evade_ip_limit(make_user):
    # ALLAUTH_TRUSTED_PROXY_COUNT is 0, so X-Forwarded-For is ignored.
    for i in range(10):
        _fail(f"user{i}@example.test", "203.0.113.60", HTTP_X_FORWARDED_FOR=f"10.0.0.{i}")
    blocked = _fail("another@example.test", "203.0.113.60", HTTP_X_FORWARDED_FOR="10.9.9.9")
    assert _locked(blocked)


def test_password_reset_requests_are_limited_per_account(make_user):
    make_user("target@example.test")
    statuses = [
        Client()
        .post(
            "/account/password/reset/",
            {"email": "target@example.test"},
            REMOTE_ADDR=f"198.51.100.{i + 1}",
        )
        .status_code
        for i in range(4)
    ]
    assert statuses == [302, 302, 302, 429]


@override_settings(SIGNUP_ENABLED=True)
def test_signups_are_limited_per_ip():
    statuses = []
    for i in range(11):
        response = Client().post(
            "/account/signup/",
            {
                "email": f"new{i}@example.test",
                "password1": PASSWORD,
                "password2": PASSWORD,
            },
            REMOTE_ADDR="203.0.113.70",
        )
        statuses.append(response.status_code)
    assert statuses[:10] == [302] * 10
    assert statuses[10] == 429


def test_rate_limited_page_is_generic_and_audited(make_user):
    make_user("target@example.test")
    for _ in range(3):
        Client().post("/account/password/reset/", {"email": "target@example.test"})
    response = Client().post("/account/password/reset/", {"email": "target@example.test"})
    assert response.status_code == 429
    assert response["Retry-After"]
    assert b"Too many attempts" in response.content
    assert b"target@example.test" not in response.content
    assert AuditEvent.objects.filter(event_type=EventType.RATE_LIMITED).exists()


def test_successful_password_reset_clears_account_lockout(make_user):
    """Recovery path for victims of a deliberate lockout."""
    from .conftest import last_email_link

    make_user("target@example.test")
    for i in range(8):
        _fail("target@example.test", f"198.51.100.{i + 1}")
    client = Client()
    client.post("/account/password/reset/", {"email": "target@example.test"})
    link = last_email_link(r"/account/password/reset/key/[^\s]+/")
    form_url = client.get(link, follow=True).redirect_chain[-1][0]
    new = "brand-new-Synthetic-pw1"
    client.post(form_url, {"password1": new, "password2": new})
    fresh = Client()
    login(fresh, "target@example.test", new, REMOTE_ADDR="203.0.113.99")
    assert is_logged_in(fresh)


def test_auth_fails_closed_when_rate_limit_store_is_unavailable(make_user):
    make_user()
    client = Client()
    with mock.patch.object(
        allauth_ratelimit.cache, "add", side_effect=RedisConnectionError("unreachable")
    ):
        response = login(client, "founder@example.test", PASSWORD)
    assert response.status_code == 503
    assert not is_logged_in(client), "login must not proceed without its rate-limit check"
    assert AuditEvent.objects.filter(event_type=EventType.STORE_UNAVAILABLE).exists()


def test_password_reset_fails_closed_when_store_is_unavailable(make_user):
    make_user()
    with mock.patch.object(
        allauth_ratelimit.cache, "add", side_effect=RedisConnectionError("unreachable")
    ):
        response = Client().post("/account/password/reset/", {"email": "founder@example.test"})
    assert response.status_code == 503
