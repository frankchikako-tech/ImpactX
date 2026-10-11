"""Breached-password validator. Never touches the network: the HIBP transport
(`_fetch_range`) is replaced with a fake in every test."""

from __future__ import annotations

import hashlib
import json
from unittest import mock

import pytest
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.test import Client, override_settings

from apps.accounts import breached
from apps.audit.models import AuditEvent, EventType

from .conftest import PASSWORD, login

pytestmark = pytest.mark.django_db

BREACHED = "Correct-horse-breached-1"
CLEAN = "Unbreached-synthetic-phrase-9"


def _suffix(password: str) -> str:
    return hashlib.sha1(password.encode()).hexdigest().upper()[5:]  # noqa: S324


def fake_range(*breached_passwords: str):
    """A fake API: returns padded suffix lists in HIBP's text format."""
    calls: list[str] = []

    def fetch(prefix: str) -> str:
        calls.append(prefix)
        lines = [f"{_suffix(p)}:12345" for p in breached_passwords]
        lines += [f"{'0' * 35}:0", f"{'F' * 35}:0"]  # padding entries
        return "\r\n".join(lines)

    fetch.calls = calls  # type: ignore[attr-defined]
    return fetch


def test_check_is_off_by_default():
    with mock.patch.object(breached, "_fetch_range") as fetch:
        validate_password(BREACHED)
    fetch.assert_not_called()


@override_settings(BREACHED_PASSWORD_CHECK="hibp")
def test_breached_password_is_rejected_and_only_a_prefix_leaves():
    fetch = fake_range(BREACHED)
    with mock.patch.object(breached, "_fetch_range", fetch), pytest.raises(ValidationError):
        validate_password(BREACHED)
    assert len(fetch.calls) == 1
    assert len(fetch.calls[0]) == 5, "only the 5-char SHA-1 prefix is sent"
    assert AuditEvent.objects.filter(event_type=EventType.BREACHED_PASSWORD_REJECTED).exists()


@override_settings(BREACHED_PASSWORD_CHECK="hibp")
def test_clean_password_passes_and_padding_is_ignored():
    with mock.patch.object(breached, "_fetch_range", fake_range(BREACHED)):
        validate_password(CLEAN)


@override_settings(BREACHED_PASSWORD_CHECK="hibp")
def test_service_failure_fails_open_without_weakening_other_rules():
    def broken(prefix: str) -> str:
        raise breached.BreachCheckUnavailableError("TimeoutError")

    with mock.patch.object(breached, "_fetch_range", broken):
        validate_password(CLEAN)  # skipped, not blocked
        with pytest.raises(ValidationError):
            validate_password("short1!")  # length rule still applies
    assert AuditEvent.objects.filter(event_type=EventType.BREACH_CHECK_UNAVAILABLE).exists()


@override_settings(BREACHED_PASSWORD_CHECK="hibp")
def test_real_transport_errors_become_unavailable():
    with (
        mock.patch("urllib.request.urlopen", side_effect=OSError("network down")),
        pytest.raises(breached.BreachCheckUnavailableError),
    ):
        breached._fetch_range("ABCDE")


def test_transport_rejects_malformed_prefixes():
    with pytest.raises(ValueError, match="prefix"):
        breached._fetch_range("../x")


@override_settings(BREACHED_PASSWORD_CHECK="hibp", BREACHED_PASSWORD_MAX_LOOKUPS_PER_MINUTE=2)
def test_outbound_lookups_are_capped():
    fetch = fake_range()
    with mock.patch.object(breached, "_fetch_range", fetch):
        for _ in range(3):
            validate_password(CLEAN)
    assert len(fetch.calls) == 2, "third lookup skipped by the global cap"
    assert AuditEvent.objects.filter(
        event_type=EventType.BREACH_CHECK_UNAVAILABLE, metadata__reason="lookup cap reached"
    ).exists()


@override_settings(BREACHED_PASSWORD_CHECK="hibp")
def test_password_change_rejects_breached_password(make_user):
    user = make_user()
    client = Client()
    login(client, user.email)
    with mock.patch.object(breached, "_fetch_range", fake_range(BREACHED)):
        response = client.post(
            "/account/password/change/",
            {"oldpassword": PASSWORD, "password1": BREACHED, "password2": BREACHED},
        )
    assert b"known data breach" in response.content
    user.refresh_from_db()
    assert user.check_password(PASSWORD)


@override_settings(BREACHED_PASSWORD_CHECK="hibp", SIGNUP_ENABLED=True)
def test_registration_applies_the_same_check():
    with mock.patch.object(breached, "_fetch_range", fake_range(BREACHED)):
        response = Client().post(
            "/account/signup/",
            {"email": "new@example.test", "password1": BREACHED, "password2": BREACHED},
        )
    assert b"known data breach" in response.content


@override_settings(BREACHED_PASSWORD_CHECK="hibp")
def test_no_password_material_is_audited_or_logged(caplog):
    digest = hashlib.sha1(BREACHED.encode()).hexdigest().upper()  # noqa: S324
    with (
        mock.patch.object(breached, "_fetch_range", fake_range(BREACHED)),
        pytest.raises(ValidationError),
    ):
        validate_password(BREACHED)
    rows = json.dumps(list(AuditEvent.objects.values()), default=str)
    for leaked in (BREACHED, digest, digest[:5], digest[5:]):
        assert leaked not in rows
        assert leaked not in caplog.text


@override_settings(BREACHED_PASSWORD_CHECK="sometimes")
def test_unknown_mode_is_rejected():
    from django.core.exceptions import ImproperlyConfigured

    with pytest.raises(ImproperlyConfigured):
        breached.BreachedPasswordValidator()
