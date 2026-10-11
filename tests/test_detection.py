"""Suspicious-login detection and security notifications."""

from __future__ import annotations

from typing import Any

import pytest
from django.core import mail
from django.test import Client, override_settings

from apps.access.roles import Role
from apps.audit.models import AuditEvent, EventType

from .conftest import fresh_totp_code, login, login_password_only

pytestmark = pytest.mark.django_db


def _count(kind: EventType) -> int:
    return AuditEvent.objects.filter(event_type=kind).count()


def _login_from(email: str, ip: str, **headers: Any) -> Client:
    client = Client(REMOTE_ADDR=ip, **headers)
    login(client, email, REMOTE_ADDR=ip, **headers)
    return client


def test_first_ever_sign_in_is_not_flagged(make_user):
    user = make_user()
    _login_from(user.email, "198.51.100.10")
    assert _count(EventType.NEW_SOURCE_LOGIN) == 0


def test_same_network_is_not_flagged(make_user):
    user = make_user()
    _login_from(user.email, "198.51.100.10")
    _login_from(user.email, "198.51.100.77")  # same /24
    assert _count(EventType.NEW_SOURCE_LOGIN) == 0


def test_new_network_is_flagged_and_user_notified(make_user):
    user = make_user()
    _login_from(user.email, "198.51.100.10")
    mail.outbox.clear()
    _login_from(user.email, "203.0.113.5")
    assert _count(EventType.NEW_SOURCE_LOGIN) == 1
    assert len(mail.outbox) == 1
    message = mail.outbox[0]
    assert message.to == [user.email]
    assert "203.0.113" not in message.body, "no IP addresses in notifications"
    assert _count(EventType.NOTIFICATION_SENT) == 1


def test_notifications_are_throttled(make_user):
    user = make_user()
    _login_from(user.email, "198.51.100.10")
    _login_from(user.email, "203.0.113.5")
    mail.outbox.clear()
    _login_from(user.email, "192.0.2.9")
    assert _count(EventType.NEW_SOURCE_LOGIN) == 2, "still recorded"
    assert mail.outbox == [], "but not emailed again within the hour"
    assert AuditEvent.objects.filter(
        event_type=EventType.NOTIFICATION_SKIPPED, metadata__reason="throttled"
    ).exists()


@override_settings(SECURITY_NOTIFICATIONS_ENABLED=False)
def test_without_an_approved_channel_events_are_recorded_not_sent(make_user):
    user = make_user()
    _login_from(user.email, "198.51.100.10")
    mail.outbox.clear()
    _login_from(user.email, "203.0.113.5")
    assert _count(EventType.NEW_SOURCE_LOGIN) == 1
    assert mail.outbox == []
    assert AuditEvent.objects.filter(
        event_type=EventType.NOTIFICATION_SKIPPED, metadata__reason="channel_not_configured"
    ).exists()


def test_delivery_failure_is_recorded_and_sign_in_still_works(make_user):
    from unittest import mock

    user = make_user()
    _login_from(user.email, "198.51.100.10")
    with mock.patch(
        "allauth.account.adapter.DefaultAccountAdapter.send_mail",
        side_effect=ConnectionRefusedError("smtp down"),
    ):
        client = _login_from(user.email, "203.0.113.5")
    assert "_auth_user_id" in client.session
    assert _count(EventType.NOTIFICATION_FAILED) == 1


def test_spoofed_forwarded_for_does_not_change_the_recorded_network(make_user):
    user = make_user()
    _login_from(user.email, "198.51.100.10")
    _login_from(user.email, "198.51.100.11", HTTP_X_FORWARDED_FOR="203.0.113.99")
    assert _count(EventType.NEW_SOURCE_LOGIN) == 0
    latest = AuditEvent.objects.filter(event_type=EventType.LOGIN_SUCCEEDED).first()
    assert latest is not None
    assert latest.ip_address == "198.51.100.11"


def test_repeated_failures_fire_once_per_threshold(make_user):
    user = make_user("target@example.test")
    for i in range(7):
        login(Client(), user.email, "wrong-password-123", REMOTE_ADDR=f"198.51.100.{i + 1}")
    assert _count(EventType.REPEATED_FAILURES) == 1
    assert any("failed sign-in" in m.subject.lower() for m in mail.outbox)


def test_repeated_failures_for_unknown_accounts_are_recorded_without_mail():
    for i in range(5):
        login(Client(), "nobody@example.test", "wrong-password-123", REMOTE_ADDR=f"198.51.100.{i}")
    assert _count(EventType.REPEATED_FAILURES) == 1
    assert mail.outbox == []


def test_repeated_mfa_failures_alert_the_account_holder(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    client = Client()
    login_password_only(client, admin.email)
    for _ in range(3):
        client.post("/account/2fa/authenticate/", {"code": "000000"})
    assert _count(EventType.REPEATED_MFA_FAILURES) == 1
    assert any("two-step" in m.subject.lower() for m in mail.outbox)
    for message in mail.outbox:
        assert "000000" not in message.body


def test_successful_mfa_does_not_raise_alerts(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    client = Client()
    login_password_only(client, admin.email)
    client.post("/account/2fa/authenticate/", {"code": fresh_totp_code(admin)})
    assert _count(EventType.REPEATED_MFA_FAILURES) == 0
