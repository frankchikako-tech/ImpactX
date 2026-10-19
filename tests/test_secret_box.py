"""Authenticator-secret encryption at rest (ADR-022)."""

from __future__ import annotations

import importlib
import json

import pytest
from allauth.mfa.models import Authenticator
from cryptography.fernet import Fernet
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, override_settings

from apps.access.roles import Role
from apps.accounts import secret_box
from apps.audit.models import AuditEvent, EventType

from .conftest import TOTP_SECRET, fresh_totp_code, is_logged_in, login, login_password_only

KEY_A = Fernet.generate_key().decode()
KEY_B = Fernet.generate_key().decode()


@pytest.fixture(autouse=True)
def _fresh_box():
    secret_box.clear_cache()
    yield
    secret_box.clear_cache()


# ------------------------------------------------------------------ primitives


def test_round_trip_uses_prefixed_authenticated_ciphertext():
    token = secret_box.encrypt(TOTP_SECRET)
    assert token.startswith(secret_box.PREFIX)
    assert TOTP_SECRET not in token
    assert secret_box.decrypt(token) == TOTP_SECRET
    assert secret_box.encrypt(TOTP_SECRET) != token, "random IV per encryption"


def test_double_encryption_is_refused():
    with pytest.raises(ValueError, match="double-encrypt"):
        secret_box.encrypt(secret_box.encrypt(TOTP_SECRET))


@pytest.mark.parametrize(
    "stored",
    [
        TOTP_SECRET,  # legacy plaintext is never accepted as-is
        secret_box.PREFIX + "garbage",
        secret_box.PREFIX,
    ],
)
def test_unreadable_values_fail_closed_without_leaking(stored):
    with pytest.raises(secret_box.SecretUnavailableError) as excinfo:
        secret_box.decrypt(stored)
    assert TOTP_SECRET not in str(excinfo.value)


def test_tampered_ciphertext_is_rejected():
    token = secret_box.encrypt(TOTP_SECRET)
    flipped = token[:-6] + ("A" if token[-6] != "A" else "B") + token[-5:]
    with pytest.raises(secret_box.SecretUnavailableError):
        secret_box.decrypt(flipped)


def test_wrong_key_cannot_decrypt():
    with override_settings(MFA_ENCRYPTION_KEYS=[KEY_A]):
        token = secret_box.encrypt(TOTP_SECRET)
    with (
        override_settings(MFA_ENCRYPTION_KEYS=[KEY_B]),
        pytest.raises(secret_box.SecretUnavailableError),
    ):
        secret_box.decrypt(token)


def test_rotation_keeps_old_ciphertext_readable_and_rekeys():
    with override_settings(MFA_ENCRYPTION_KEYS=[KEY_A]):
        old_token = secret_box.encrypt(TOTP_SECRET)
    with override_settings(MFA_ENCRYPTION_KEYS=[KEY_B, KEY_A]):  # new key first
        assert secret_box.decrypt(old_token) == TOTP_SECRET
        new_token = secret_box.rotate(old_token)
    with override_settings(MFA_ENCRYPTION_KEYS=[KEY_B]):  # old key retired
        assert secret_box.decrypt(new_token) == TOTP_SECRET
        with pytest.raises(secret_box.SecretUnavailableError):
            secret_box.decrypt(old_token)


def test_invalid_key_configuration_is_rejected_without_echoing_it():
    from django.core.exceptions import ImproperlyConfigured

    with pytest.raises(ImproperlyConfigured) as excinfo:
        secret_box.validate_keys(["definitely-not-a-key"])
    assert "definitely-not-a-key" not in str(excinfo.value)
    with pytest.raises(ImproperlyConfigured):
        secret_box.validate_keys([])


# ------------------------------------------------------------ storage via allauth


@pytest.mark.django_db
def test_allauth_activation_stores_only_ciphertext(make_user):
    founder = make_user()
    client = Client()
    login(client, founder.email)
    client.get("/account/2fa/totp/activate/")
    secret = client.session["mfa.totp.secret"]
    from .conftest import totp_code

    client.post("/account/2fa/totp/activate/", {"code": totp_code(secret)})
    stored = Authenticator.objects.get(user=founder, type="totp").data["secret"]
    assert secret_box.is_encrypted(stored)
    assert secret not in json.dumps(list(Authenticator.objects.values("data")))
    assert secret_box.decrypt(stored) == secret


@pytest.mark.django_db
def test_unreadable_stored_secret_fails_closed_and_is_audited(make_user, caplog):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    Authenticator.objects.filter(user=admin).update(data={"secret": TOTP_SECRET})  # plaintext
    client = Client()
    login_password_only(client, admin.email)
    response = client.post("/account/2fa/authenticate/", {"code": fresh_totp_code(admin)})
    assert response.status_code == 200
    assert not is_logged_in(client)
    assert AuditEvent.objects.filter(event_type=EventType.MFA_SECRET_UNAVAILABLE).exists()
    assert TOTP_SECRET not in caplog.text
    assert TOTP_SECRET not in json.dumps(list(AuditEvent.objects.values()), default=str)


# ------------------------------------------------------------------- migration


@pytest.mark.django_db
def test_migration_encrypts_legacy_plaintext_and_is_idempotent(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    Authenticator.objects.filter(user=admin).update(data={"secret": TOTP_SECRET})

    first = secret_box.migrate_stored_secrets(Authenticator.objects.all())
    stored_once = Authenticator.objects.get(user=admin).data["secret"]
    second = secret_box.migrate_stored_secrets(Authenticator.objects.all())

    assert first["encrypted"] == 1
    assert second == {"encrypted": 0, "rotated": 0, "already_encrypted": 1, "unreadable": 0}
    assert Authenticator.objects.get(user=admin).data["secret"] == stored_once
    assert secret_box.decrypt(stored_once) == TOTP_SECRET

    client = Client()
    login(client, admin.email)  # MFA still works after migration
    assert is_logged_in(client)
    assert client.get("/staff/users/").status_code == 200


@pytest.mark.django_db
def test_data_migration_module_forward_and_reverse(make_user):
    from django.apps import apps as global_apps

    migration = importlib.import_module("apps.accounts.migrations.0003_encrypt_mfa_secrets")
    user = make_user("plain@example.test", mfa=True)
    Authenticator.objects.filter(user=user).update(data={"secret": TOTP_SECRET})

    migration.forward(global_apps, None)
    assert secret_box.is_encrypted(Authenticator.objects.get(user=user).data["secret"])
    migration.reverse(global_apps, None)
    assert Authenticator.objects.get(user=user).data["secret"] == TOTP_SECRET


@pytest.mark.django_db
def test_rotation_command_rekeys_without_locking_users_out(make_user):
    with override_settings(MFA_ENCRYPTION_KEYS=[KEY_A]):
        admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    with override_settings(MFA_ENCRYPTION_KEYS=[KEY_B, KEY_A]):
        call_command("encrypt_mfa_secrets", "--rotate")
    with override_settings(MFA_ENCRYPTION_KEYS=[KEY_B]):  # old key removed
        client = Client()
        login(client, admin.email)
        assert is_logged_in(client)
    assert AuditEvent.objects.filter(event_type=EventType.MFA_SECRETS_MAINTAINED).exists()


@pytest.mark.django_db
def test_check_command_reports_without_changing(make_user):
    user = make_user("plain@example.test", mfa=True)
    Authenticator.objects.filter(user=user).update(data={"secret": TOTP_SECRET})
    with pytest.raises(CommandError, match="Action needed"):
        call_command("encrypt_mfa_secrets", "--check")
    assert Authenticator.objects.get(user=user).data["secret"] == TOTP_SECRET
    call_command("encrypt_mfa_secrets")
    call_command("encrypt_mfa_secrets", "--check")  # now clean


@pytest.mark.django_db
def test_unreadable_rows_are_reported_and_left_untouched(make_user):
    with override_settings(MFA_ENCRYPTION_KEYS=[KEY_A]):
        user = make_user("lost@example.test", mfa=True)
    stored = Authenticator.objects.get(user=user).data["secret"]
    with override_settings(MFA_ENCRYPTION_KEYS=[KEY_B]), pytest.raises(CommandError):
        call_command("encrypt_mfa_secrets")
    assert Authenticator.objects.get(user=user).data["secret"] == stored
