"""Audit trail integrity and content hygiene."""

from __future__ import annotations

import json

import pytest
from django.db import connection

from apps.audit.models import AuditEvent, AuditImmutableError, EventType, Outcome
from apps.audit.services import MAX_METADATA_BYTES, identifier_hash, record

from .conftest import PASSWORD, login

pytestmark = pytest.mark.django_db


def _event() -> AuditEvent:
    event = record(EventType.LOGOUT, Outcome.SUCCESS)
    assert event is not None
    return event


def test_events_cannot_be_modified():
    event = _event()
    event.outcome = Outcome.FAILURE
    with pytest.raises(AuditImmutableError):
        event.save()


def test_events_cannot_be_deleted():
    event = _event()
    with pytest.raises(AuditImmutableError):
        event.delete()
    with pytest.raises(AuditImmutableError):
        AuditEvent.objects.all().delete()
    with pytest.raises(AuditImmutableError):
        AuditEvent.objects.update(outcome=Outcome.FAILURE)
    assert AuditEvent.objects.count() == 1


@pytest.mark.skipif(connection.vendor != "postgresql", reason="trigger exists on PostgreSQL only")
def test_database_rejects_raw_update_and_delete():
    from django.db import DatabaseError, transaction

    _event()
    for sql in ("UPDATE audit_auditevent SET outcome = 'failure'", "DELETE FROM audit_auditevent"):
        with pytest.raises(DatabaseError), transaction.atomic(), connection.cursor() as cur:
            cur.execute(sql)
    assert AuditEvent.objects.count() == 1


def test_sensitive_metadata_is_redacted_and_size_capped():
    event = record(
        EventType.PROFILE_UPDATED,
        Outcome.SUCCESS,
        metadata={"password": "hunter2", "nested": {"token": "abc"}, "note": "secret=xyz"},
    )
    assert event is not None
    dumped = json.dumps(event.metadata)
    for leaked in ("hunter2", "abc", "xyz"):
        assert leaked not in dumped
    big = record(EventType.PROFILE_UPDATED, Outcome.SUCCESS, metadata={"x": "a" * 5000})
    assert big is not None
    assert big.metadata == {"truncated": True}
    assert MAX_METADATA_BYTES < 5000


def test_identifier_hash_is_stable_and_not_reversible_text():
    digest = identifier_hash("Founder@Example.test ")
    assert digest == identifier_hash("founder@example.test")
    assert "founder" not in digest
    assert len(digest) == 32


def test_failed_login_audit_stores_hash_not_email_or_password(client, make_user):
    make_user("real@example.test")
    login(client, "real@example.test", "my-wrong-Passw0rd")
    event = AuditEvent.objects.get(event_type=EventType.LOGIN_FAILED)
    blob = json.dumps(event.metadata)
    assert "real@example.test" not in blob
    assert "my-wrong-Passw0rd" not in blob
    assert event.metadata["identifier_hash"] == identifier_hash("real@example.test")
    assert event.ip_address == "127.0.0.1"
    assert event.request_id


def test_successful_login_records_actor_and_request_id(client, make_user):
    user = make_user()
    login(client, "founder@example.test")
    event = AuditEvent.objects.get(event_type=EventType.LOGIN_SUCCEEDED)
    assert event.actor_public_id == user.public_id
    assert event.target_public_id == user.public_id
    assert len(event.request_id) == 32


def test_no_secret_reaches_the_audit_table_during_full_flows(client, make_user):
    """Run the sensitive flows end to end, then scan every stored record."""
    from django.core import mail

    from .conftest import last_email_link

    make_user("flow@example.test")
    login(client, "flow@example.test", "wrong-Passw0rd-guess")
    login(client, "flow@example.test")
    session_key = client.session.session_key
    assert session_key
    client.post(
        "/account/password/change/",
        {
            "oldpassword": PASSWORD,
            "password1": "Changed-passw0rd-1",
            "password2": "Changed-passw0rd-1",
        },
    )
    client.post("/account/logout/")
    client.post("/account/password/reset/", {"email": "flow@example.test"})
    reset_key = (
        last_email_link(r"/account/password/reset/key/[^\s]+/").rstrip("/").rsplit("/", 1)[-1]
    )

    rows = json.dumps(list(AuditEvent.objects.values()), default=str)
    for secret in (PASSWORD, "wrong-Passw0rd-guess", "Changed-passw0rd-1", reset_key, session_key):
        assert secret not in rows
    assert "flow@example.test" not in rows
    assert len(mail.outbox) >= 1
