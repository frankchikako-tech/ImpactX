import uuid

import pytest
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction

from apps.accounts.models import User

pytestmark = pytest.mark.django_db


def test_create_user_normalises_email_and_hashes_password():
    user = User.objects.create_user("Founder@Example.TEST", "synthetic-pass-123!")
    assert user.email == "founder@example.test"
    assert user.password != "synthetic-pass-123!"
    assert user.check_password("synthetic-pass-123!")
    assert isinstance(user.public_id, uuid.UUID)


def test_email_uniqueness_is_case_insensitive():
    User.objects.create_user("founder@example.test", "synthetic-pass-123!")
    with pytest.raises(ValidationError):
        User.objects.create_user("FOUNDER@example.test", "synthetic-pass-123!")


def test_database_constraint_blocks_case_variant_duplicates():
    User.objects.create_user("founder@example.test", "synthetic-pass-123!")
    with pytest.raises(IntegrityError), transaction.atomic():
        # Bypass model validation to prove the database itself enforces it.
        User.objects.bulk_create([User(email="Founder@Example.test")])


def test_create_user_cannot_escalate_privileges():
    user = User.objects.create_user(
        "founder@example.test", "synthetic-pass-123!", is_staff=True, is_superuser=True
    )
    assert user.is_staff is False
    assert user.is_superuser is False


def test_user_without_password_cannot_log_in():
    user = User.objects.create_user("invited@example.test")
    assert user.has_usable_password() is False


def test_email_required():
    with pytest.raises(ValueError, match="email"):
        User.objects.create_user("", "synthetic-pass-123!")


def test_password_policy_rejects_short_and_common_passwords():
    from django.contrib.auth.password_validation import validate_password

    with pytest.raises(ValidationError):
        validate_password("short1!")
    with pytest.raises(ValidationError):
        validate_password("password1234")
    validate_password("correct-horse-battery-staple-42")


def test_password_policy_has_no_composition_rules_and_allows_long_passphrases():
    from django.contrib.auth.password_validation import validate_password

    validate_password("482915736048271593")  # digits only: allowed (ASVS V6.2.5)
    validate_password("correct horse battery staple " * 3)  # >64 chars allowed (V6.2.9)


def test_password_policy_rejects_context_words():
    from django.contrib.auth.password_validation import validate_password

    for password in ("MyImpactXpassword", "byu-pathway-2026!", "Pathway-founder-22"):
        with pytest.raises(ValidationError):
            validate_password(password)
