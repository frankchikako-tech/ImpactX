"""Authenticated encryption for authenticator (TOTP) secrets at rest (ADR-022).

* Fernet (AES-128-CBC + HMAC-SHA256, from the maintained `cryptography`
  package) via MultiFernet: the first key encrypts, every listed key decrypts,
  so keys can be rotated without locking anyone out.
* Keys come from MFA_ENCRYPTION_KEYS (env IMPACTX_MFA_ENCRYPTION_KEYS), which is
  separate from Django's SECRET_KEY. Production refuses to start without valid
  keys or with the development key (config/settings/production.py).
* Ciphertext is stored as "ix1:" + Fernet token. The prefix makes encrypted
  values recognisable, so migrations never double-encrypt, and anything without
  it is treated as legacy plaintext.

Decryption failures raise SecretUnavailableError, which never contains key or
secret material; callers fail closed (the code is rejected and the event audited).
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

PREFIX = "ix1:"


class SecretUnavailableError(Exception):
    """A stored secret could not be decrypted. Carries no secret material."""


def is_encrypted(value: str) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


def validate_keys(keys: list[str] | tuple[str, ...]) -> None:
    """Raise ImproperlyConfigured unless every key is a valid Fernet key."""
    if not keys:
        raise ImproperlyConfigured("IMPACTX_MFA_ENCRYPTION_KEYS must list at least one key.")
    for index, key in enumerate(keys):
        try:
            Fernet(key.encode("ascii"))
        except (ValueError, UnicodeEncodeError):
            # Never echo the key itself.
            raise ImproperlyConfigured(
                f"IMPACTX_MFA_ENCRYPTION_KEYS entry {index + 1} is not a valid Fernet key."
            ) from None


@lru_cache(maxsize=8)
def _box(keys: tuple[str, ...]) -> MultiFernet:
    validate_keys(keys)
    return MultiFernet([Fernet(k.encode("ascii")) for k in keys])


def _current_box() -> MultiFernet:
    return _box(tuple(settings.MFA_ENCRYPTION_KEYS))


def encrypt(plaintext: str) -> str:
    if is_encrypted(plaintext):
        raise ValueError("Refusing to double-encrypt an already encrypted value.")
    token = _current_box().encrypt(plaintext.encode("utf-8"))
    return PREFIX + token.decode("ascii")


def decrypt(stored: str) -> str:
    if not is_encrypted(stored):
        # Legacy plaintext must be migrated (encrypt_mfa_secrets); never accept it.
        raise SecretUnavailableError("Stored secret is not encrypted.")
    try:
        return _current_box().decrypt(stored[len(PREFIX) :].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeError):
        raise SecretUnavailableError("Stored secret could not be decrypted.") from None


def rotate(stored: str) -> str:
    """Re-encrypt under the current primary key (MultiFernet.rotate)."""
    if not is_encrypted(stored):
        raise SecretUnavailableError("Stored secret is not encrypted.")
    try:
        token = _current_box().rotate(stored[len(PREFIX) :].encode("ascii"))
    except (InvalidToken, ValueError):
        raise SecretUnavailableError("Stored secret could not be decrypted.") from None
    return PREFIX + token.decode("ascii")


def clear_cache() -> None:
    _box.cache_clear()


def migrate_stored_secrets(
    authenticators: Any, *, rotate_keys: bool = False, dry_run: bool = False
) -> dict[str, int]:
    """Encrypt legacy plaintext TOTP secrets (and optionally rotate keys).

    Idempotent: values already carrying the prefix are never encrypted again.
    Unreadable values are counted, logged without content, and left untouched.
    `authenticators` is a queryset of allauth Authenticator rows (works with the
    historical model inside migrations too).
    """
    from django.db import transaction

    counts = {"encrypted": 0, "rotated": 0, "already_encrypted": 0, "unreadable": 0}
    for pk in authenticators.filter(type="totp").values_list("pk", flat=True):
        with transaction.atomic():
            row = authenticators.select_for_update().get(pk=pk)
            stored = row.data.get("secret", "")
            if not is_encrypted(stored):
                counts["encrypted"] += 1
                new_value = encrypt(stored)
            else:
                try:
                    decrypt(stored)
                except SecretUnavailableError:
                    counts["unreadable"] += 1
                    continue
                counts["already_encrypted"] += 1
                if not rotate_keys:
                    continue
                counts["rotated"] += 1
                new_value = rotate(stored)
            if not dry_run:
                row.data = {**row.data, "secret": new_value}
                row.save(update_fields=["data"])
    if counts["unreadable"]:
        import logging

        logging.getLogger("impactx.security").error(
            "Authenticator secrets could not be decrypted with the configured keys",
            extra={"unreadable_count": counts["unreadable"]},
        )
    return counts


def decrypt_stored_secrets(authenticators: Any) -> int:
    """Reverse of the data migration (rollback only). Requires the keys."""
    from django.db import transaction

    restored = 0
    for pk in authenticators.filter(type="totp").values_list("pk", flat=True):
        with transaction.atomic():
            row = authenticators.select_for_update().get(pk=pk)
            stored = row.data.get("secret", "")
            if is_encrypted(stored):
                row.data = {**row.data, "secret": decrypt(stored)}
                row.save(update_fields=["data"])
                restored += 1
    return restored
