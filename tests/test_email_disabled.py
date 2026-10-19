"""Explicit "email disabled" mode (ADR-023): no silent drops, no oracle."""

from __future__ import annotations

from unittest import mock

import pytest
from django.core import mail
from django.core.mail import EmailMessage
from django.test import Client, override_settings

from apps.audit.models import AuditEvent, EventType
from apps.core.mail import DisabledEmailBackend, EmailDeliveryDisabledError

from .conftest import PASSWORD, is_logged_in, login, normalise

pytestmark = pytest.mark.django_db

disabled = override_settings(EMAIL_DISABLED=True)


def test_backend_refuses_to_send_instead_of_dropping():
    backend = DisabledEmailBackend()
    assert backend.send_messages([]) == 0
    with pytest.raises(EmailDeliveryDisabledError, match="IMPACTX_EMAIL_DISABLED"):
        backend.send_messages([EmailMessage("s", "b", "a@example.test", ["b@example.test"])])


@disabled
def test_password_reset_is_refused_identically_for_known_and_unknown(make_user):
    make_user("real@example.test")
    known = Client().post("/account/password/reset/", {"email": "real@example.test"})
    unknown = Client().post("/account/password/reset/", {"email": "nobody@example.test"})
    assert known.status_code == unknown.status_code == 503
    assert normalise(known.content) == normalise(unknown.content)
    assert mail.outbox == []
    assert AuditEvent.objects.filter(event_type=EventType.EMAIL_UNAVAILABLE).count() == 2


@disabled
def test_email_change_is_refused(make_user):
    user = make_user()
    client = Client()
    login(client, user.email)
    response = client.post("/account/email/", {"action_add": "", "email": "new@example.test"})
    assert response.status_code == 503
    assert b"switched off" in response.content


@disabled
def test_pages_still_render_and_login_works(make_user):
    user = make_user()
    assert Client().get("/account/password/reset/").status_code == 200
    client = Client()
    login(client, user.email)
    assert is_logged_in(client)


@disabled
def test_password_change_still_works_without_notifications(make_user):
    user = make_user()
    client = Client()
    login(client, user.email)
    client.post(
        "/account/password/change/",
        {
            "oldpassword": PASSWORD,
            "password1": "New-synthetic-pw-123",
            "password2": "New-synthetic-pw-123",
        },
    )
    user.refresh_from_db()
    assert user.check_password("New-synthetic-pw-123")
    assert mail.outbox == [], "no message may be sent in disabled mode"
    skipped = AuditEvent.objects.filter(
        event_type=EventType.NOTIFICATION_SKIPPED, metadata__reason="email_disabled"
    )
    first = skipped.first()
    assert first is not None, "the undeliverable security notification is recorded, not dropped"
    assert first.metadata["kind"] == "password_changed"


@disabled
def test_email_confirmation_is_not_blocked_because_it_sends_nothing(make_user):
    response = Client().post("/account/confirm-email/not-a-real-key/")
    assert response.status_code != 503
    assert not AuditEvent.objects.filter(event_type=EventType.EMAIL_UNAVAILABLE).exists()


@disabled
def test_any_other_send_attempt_becomes_a_clear_503(make_user):
    make_user("unverified@example.test", verified=False)
    with mock.patch(
        "allauth.account.adapter.DefaultAccountAdapter.send_mail",
        side_effect=EmailDeliveryDisabledError("disabled"),
    ):
        response = login(Client(), "unverified@example.test")  # triggers a verification email
    assert response.status_code == 503
    assert AuditEvent.objects.filter(
        event_type=EventType.EMAIL_UNAVAILABLE, metadata__action="send_attempt"
    ).exists()


def test_normal_mode_is_unaffected(make_user):
    make_user("real@example.test")
    response = Client().post("/account/password/reset/", {"email": "real@example.test"})
    assert response.status_code == 302
    assert len(mail.outbox) == 1
