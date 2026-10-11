"""Translate framework authentication signals into audit events.

Receivers record identifiers and outcomes only: never credentials, keys or
email addresses in clear (failed logins store a keyed hash of the identifier).
"""

from __future__ import annotations

from typing import Any

from allauth.account import signals as allauth_signals
from allauth.mfa import signals as mfa_signals
from django.contrib.auth import signals as auth_signals
from django.dispatch import receiver
from django.http import HttpRequest

from .models import EventType, Outcome
from .services import identifier_hash, record

USER = "user"


def _target(user: Any) -> dict[str, Any]:
    return {"target_type": USER, "target_public_id": getattr(user, "public_id", None)}


@receiver(auth_signals.user_logged_in)
def on_login(sender: Any, request: HttpRequest | None, user: Any, **kwargs: Any) -> None:
    event = record(
        EventType.LOGIN_SUCCEEDED,
        Outcome.SUCCESS,
        request=request,
        actor_public_id=user.public_id,
        **_target(user),
    )
    from .detection import check_new_source

    check_new_source(user, event, request)


@receiver(auth_signals.user_login_failed)
def on_login_failed(
    sender: Any, credentials: dict[str, Any], request: HttpRequest | None = None, **kwargs: Any
) -> None:
    identifier = str(credentials.get("email") or credentials.get("username") or "")
    digest = identifier_hash(identifier) if identifier else None
    record(
        EventType.LOGIN_FAILED,
        Outcome.FAILURE,
        request=request,
        metadata={"identifier_hash": digest} if digest else {},
    )
    if digest:
        from django.contrib.auth import get_user_model

        from .detection import check_repeated_failures

        account = get_user_model().objects.filter(email__iexact=identifier.strip()).first()
        check_repeated_failures(digest, request, user=account)


@receiver(auth_signals.user_logged_out)
def on_logout(sender: Any, request: HttpRequest | None, user: Any, **kwargs: Any) -> None:
    if user is None:
        return
    record(
        EventType.LOGOUT,
        Outcome.SUCCESS,
        request=request,
        actor_public_id=user.public_id,
        **_target(user),
    )


@receiver(allauth_signals.user_signed_up)
def on_signup(sender: Any, request: HttpRequest, user: Any, **kwargs: Any) -> None:
    record(
        EventType.SIGNUP,
        Outcome.SUCCESS,
        request=request,
        actor_public_id=user.public_id,
        **_target(user),
    )


@receiver(allauth_signals.password_changed)
def on_password_changed(sender: Any, request: HttpRequest, user: Any, **kwargs: Any) -> None:
    record(EventType.PASSWORD_CHANGED, Outcome.SUCCESS, request=request, **_target(user))


@receiver(allauth_signals.password_reset)
def on_password_reset(sender: Any, request: HttpRequest, user: Any, **kwargs: Any) -> None:
    record(
        EventType.PASSWORD_RESET_COMPLETED,
        Outcome.SUCCESS,
        request=request,
        actor_public_id=user.public_id,
        **_target(user),
    )


@receiver(allauth_signals.email_confirmed)
def on_email_confirmed(
    sender: Any, request: HttpRequest, email_address: Any, **kwargs: Any
) -> None:
    record(
        EventType.EMAIL_CONFIRMED, Outcome.SUCCESS, request=request, **_target(email_address.user)
    )


@receiver(allauth_signals.email_added)
def on_email_added(sender: Any, request: HttpRequest, user: Any, **kwargs: Any) -> None:
    record(EventType.EMAIL_ADDED, Outcome.SUCCESS, request=request, **_target(user))


@receiver(allauth_signals.email_removed)
def on_email_removed(sender: Any, request: HttpRequest, user: Any, **kwargs: Any) -> None:
    record(EventType.EMAIL_REMOVED, Outcome.SUCCESS, request=request, **_target(user))


@receiver(allauth_signals.email_changed)
def on_email_changed(sender: Any, request: HttpRequest, user: Any, **kwargs: Any) -> None:
    record(EventType.EMAIL_CHANGED, Outcome.SUCCESS, request=request, **_target(user))


# ----------------------------------------------------------------------- MFA


@receiver(mfa_signals.authenticator_added)
def on_authenticator_added(
    sender: Any, request: HttpRequest, user: Any, authenticator: Any, **kwargs: Any
) -> None:
    record(
        EventType.MFA_ENABLED,
        Outcome.SUCCESS,
        request=request,
        metadata={"type": authenticator.type},
        **_target(user),
    )


@receiver(mfa_signals.authenticator_removed)
def on_authenticator_removed(
    sender: Any, request: HttpRequest, user: Any, authenticator: Any, **kwargs: Any
) -> None:
    from apps.accounts.mfa import delete_recovery_codes

    # Recovery codes are only meaningful alongside an authenticator.
    delete_recovery_codes(authenticator.user)
    record(
        EventType.MFA_DISABLED,
        Outcome.SUCCESS,
        request=request,
        metadata={"type": authenticator.type},
        **_target(authenticator.user),
    )


@receiver(mfa_signals.authenticator_used)
def on_authenticator_used(
    sender: Any, request: HttpRequest, user: Any, authenticator: Any, **kwargs: Any
) -> None:
    record(
        EventType.MFA_SUCCEEDED,
        Outcome.SUCCESS,
        request=request,
        metadata={
            "type": authenticator.type,
            "reauthenticated": bool(kwargs.get("reauthenticated")),
        },
        **_target(user),
    )
