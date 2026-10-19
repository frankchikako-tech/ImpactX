"""Multi-factor authentication: TOTP (allauth) plus ImpactX recovery codes.

Why our own recovery codes (ADR-018): allauth 65.19 derives its recovery codes
from a seed stored in the database (re-derivable, and viewable again after
issue). ImpactX codes are 120-bit random values stored only as SHA-256 digests,
shown once, and consumed with an atomic conditional UPDATE so a code cannot be
used twice, even by concurrent requests.

They are accepted in the same "code" field as TOTP codes through allauth's
supported MFA_FORMS hook, so login and reauthentication flows stay allauth's.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Any

from allauth.account.internal.flows.login import record_authentication
from allauth.core import context
from allauth.mfa.adapter import DefaultMFAAdapter, get_adapter
from allauth.mfa.base.forms import AuthenticateForm as AllauthAuthenticateForm
from allauth.mfa.base.forms import ReauthenticateForm as AllauthReauthenticateForm
from allauth.mfa.base.internal.flows import check_rate_limit
from allauth.mfa.models import Authenticator
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from apps.audit.models import EventType, Outcome
from apps.audit.services import record

from . import secret_box
from .models import RecoveryCode, User

# Crockford base32: no I, L, O or U, so codes are easy to read and type.
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CODE_CHARS = 24  # 24 x 5 bits = 120 bits
_GROUP = 4
_CONFUSABLES = str.maketrans({"O": "0", "I": "1", "L": "1"})


# --------------------------------------------------------------------- codes


def _normalise(raw: str) -> str | None:
    cleaned = "".join(raw.split()).replace("-", "").upper().translate(_CONFUSABLES)
    if len(cleaned) != _CODE_CHARS or any(ch not in _ALPHABET for ch in cleaned):
        return None
    return cleaned


def _digest(normalised: str) -> str:
    return hashlib.sha256(normalised.encode("ascii")).hexdigest()


def _format(code: str) -> str:
    return "-".join(code[i : i + _GROUP] for i in range(0, len(code), _GROUP))


def looks_like_recovery_code(raw: str) -> bool:
    return _normalise(raw) is not None


def has_totp(user: Any) -> bool:
    if not getattr(user, "is_authenticated", False):
        return False
    return bool(
        Authenticator.objects.filter(user_id=user.pk, type=Authenticator.Type.TOTP).exists()
    )


def generate_recovery_codes(user: User) -> list[str]:
    """Replace the user's recovery codes. Returns plaintext codes for one-time display."""
    if not has_totp(user):
        raise ValueError("Recovery codes require an active authenticator app.")
    codes = [
        "".join(secrets.choice(_ALPHABET) for _ in range(_CODE_CHARS))
        for _ in range(settings.RECOVERY_CODE_COUNT)
    ]
    with transaction.atomic():
        RecoveryCode.objects.filter(user=user).delete()
        RecoveryCode.objects.bulk_create(
            RecoveryCode(user=user, code_hash=_digest(code)) for code in codes
        )
    return [_format(code) for code in codes]


def consume_recovery_code(user: User, raw: str) -> bool:
    """Mark a code used. The conditional UPDATE is atomic, so of two concurrent
    attempts with the same code exactly one succeeds."""
    normalised = _normalise(raw)
    if normalised is None:
        return False
    updated = RecoveryCode.objects.filter(
        user=user, code_hash=_digest(normalised), used_at__isnull=True
    ).update(used_at=timezone.now())
    return updated == 1


def remaining_recovery_codes(user: User) -> int:
    return RecoveryCode.objects.filter(user=user, used_at__isnull=True).count()


def delete_recovery_codes(user: User) -> None:
    RecoveryCode.objects.filter(user=user).delete()


# --------------------------------------------------------------------- forms


class _RecoveryCodeMixin:
    """Accept a recovery code in place of a TOTP code. Shares allauth's MFA rate
    limit (the `login_failed` action keyed per user)."""

    user: User
    cleaned_data: dict[str, Any]
    reauthentication = False
    _used_recovery_code = False

    def clean_code(self) -> str:
        code: str = self.cleaned_data["code"]
        if not looks_like_recovery_code(code):
            try:
                return str(super().clean_code())  # type: ignore[misc]
            except ValidationError:  # wrong code or rate-limited: both count as failures
                _record_mfa_failure(self.user, kind="totp")
                raise
            except secret_box.SecretUnavailableError:
                # Fail closed: an unreadable secret never authenticates. Operators
                # are alerted; the user sees the generic "incorrect code" error.
                _record_secret_unavailable(self.user)
                raise get_adapter().validation_error("incorrect_code") from None
        clear_rate_limit = check_rate_limit(self.user)
        if consume_recovery_code(self.user, code):
            clear_rate_limit()
            self._used_recovery_code = True
            return code
        _record_mfa_failure(self.user, kind="recovery_code")
        raise get_adapter().validation_error("incorrect_code")

    def save(self) -> None:
        if not self._used_recovery_code:
            super().save()  # type: ignore[misc]
            return
        extra: dict[str, Any] = {"type": "recovery_code"}
        if self.reauthentication:
            extra["reauthenticated"] = True
        record_authentication(context.request, self.user, "mfa", **extra)
        record(
            EventType.RECOVERY_CODE_USED,
            Outcome.SUCCESS,
            request=context.request,
            actor_public_id=self.user.public_id,
            target_type="user",
            target_public_id=self.user.public_id,
            metadata={"remaining": remaining_recovery_codes(self.user)},
        )
        from apps.audit.notifications import notify

        notify(self.user, "recovery_code_used", request=context.request)


class AuthenticateForm(_RecoveryCodeMixin, AllauthAuthenticateForm):  # type: ignore[misc]
    pass


class ReauthenticateForm(_RecoveryCodeMixin, AllauthReauthenticateForm):  # type: ignore[misc]
    reauthentication = True


def _record_secret_unavailable(user: User) -> None:
    import logging

    logging.getLogger("impactx.security").error(
        "Authenticator secret could not be decrypted (missing key or unmigrated row)"
    )
    record(
        EventType.MFA_SECRET_UNAVAILABLE,
        Outcome.FAILURE,
        request=context.request,
        target_type="user",
        target_public_id=user.public_id,
    )


def _record_mfa_failure(user: User, *, kind: str) -> None:
    request = context.request
    record(
        EventType.MFA_FAILED,
        Outcome.FAILURE,
        request=request,
        target_type="user",
        target_public_id=user.public_id,
        metadata={"kind": kind},
    )
    from apps.audit.detection import check_repeated_mfa_failures

    check_repeated_mfa_failures(user, request=request)


# ------------------------------------------------------------------- adapter


class MFAAdapter(DefaultMFAAdapter):  # type: ignore[misc]
    def encrypt(self, text: str) -> str:
        """allauth stores TOTP secrets via this hook (verified in allauth 65.19.7:
        TOTP.activate -> encrypt, TOTP.validate_code -> decrypt). ADR-022."""
        return secret_box.encrypt(text)

    def decrypt(self, encrypted_text: str) -> str:
        return secret_box.decrypt(encrypted_text)

    def can_delete_authenticator(self, authenticator: Authenticator) -> bool:
        """Holders of privileged roles may not remove their second factor. Lost
        devices are handled by recovery codes or an administrator reset."""
        from apps.access.policy import holds_privileged_role

        return not holds_privileged_role(authenticator.user)
