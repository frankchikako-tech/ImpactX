"""Encrypt existing plaintext TOTP secrets (ADR-022).

Idempotent and safe to re-run: rows already encrypted are skipped. Requires
IMPACTX_MFA_ENCRYPTION_KEYS (production settings refuse to start without it).
Reverse decrypts back to plaintext for an emergency rollback only.
"""

from django.db import migrations


def forward(apps, schema_editor):  # type: ignore[no-untyped-def]
    from apps.accounts.secret_box import migrate_stored_secrets

    Authenticator = apps.get_model("mfa", "Authenticator")
    migrate_stored_secrets(Authenticator.objects.all())


def reverse(apps, schema_editor):  # type: ignore[no-untyped-def]
    from apps.accounts.secret_box import decrypt_stored_secrets

    Authenticator = apps.get_model("mfa", "Authenticator")
    decrypt_stored_secrets(Authenticator.objects.all())


class Migration(migrations.Migration):
    dependencies = [
        ("accounts", "0002_recoverycode"),
        ("mfa", "0003_authenticator_type_uniq"),
    ]

    operations = [migrations.RunPython(forward, reverse)]
