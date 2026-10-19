"""ImpactX policy hooks for django-allauth."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from allauth.account.adapter import DefaultAccountAdapter
from django.conf import settings
from django.core.exceptions import ValidationError
from django.http import HttpRequest

from apps.audit.models import EventType, Outcome
from apps.audit.services import record


class AccountAdapter(DefaultAccountAdapter):
    def is_open_for_signup(self, request: HttpRequest) -> bool:
        if settings.SIGNUP_ENABLED:
            return True
        if request.method == "POST":
            record(EventType.SIGNUP_BLOCKED, Outcome.DENIED, request=request)
        return False

    def pre_authenticate(self, request: HttpRequest, **credentials: Any) -> None:
        """allauth enforces the `login_failed` limits here (per IP and per account
        identifier) by raising a generic form error. Audit when that happens."""
        try:
            super().pre_authenticate(request, **credentials)
        except ValidationError:
            from apps.audit.services import identifier_hash

            identifier = str(credentials.get("email") or credentials.get("username") or "")
            record(
                EventType.RATE_LIMITED,
                Outcome.DENIED,
                request=request,
                metadata={
                    "action": "login_failed",
                    "identifier_hash": identifier_hash(identifier) if identifier else None,
                },
            )
            raise

    def save_user(self, request: HttpRequest, user: Any, form: Any, commit: bool = True) -> Any:
        user = super().save_user(request, user, form, commit=commit)
        if commit:
            # Self-registration exists for founders. Any other role is granted
            # later by an administrator; nothing in the form can request one.
            from apps.access.roles import Role
            from apps.access.services import grant_role_by_system

            grant_role_by_system(user, Role.FOUNDER, reason="self-registration")
        return user

    def send_notification_mail(
        self,
        template_prefix: str,
        user: Any,
        context: dict[str, Any] | None = None,
        email: str | None = None,
    ) -> None:
        """allauth's security notifications (password changed or reset, email
        changed, authenticator added or removed). In email-disabled mode they cannot
        be delivered; record that explicitly instead of dropping them (ADR-023)."""
        if settings.EMAIL_DISABLED:
            record(
                EventType.NOTIFICATION_SKIPPED,
                Outcome.FAILURE,
                request=getattr(self, "request", None),
                target_type="user",
                target_public_id=getattr(user, "public_id", None),
                metadata={
                    "kind": template_prefix.rsplit("/", 1)[-1][:60],
                    "reason": "email_disabled",
                },
            )
            return
        super().send_notification_mail(template_prefix, user, context, email)

    def send_password_reset_mail(self, user: Any, email: str, context: dict[str, Any]) -> None:
        super().send_password_reset_mail(user, email, context)
        # Recorded only for existing accounts; the HTTP response is identical
        # either way, so this does not create an enumeration channel.
        record(
            EventType.PASSWORD_RESET_REQUESTED,
            Outcome.SUCCESS,
            request=context.get("request"),
            target_type="user",
            target_public_id=user.public_id,
        )

    def is_safe_url(self, url: str | None) -> bool:
        """Redirects only to local paths on this site.

        Rejects absolute URLs (even to allowed hosts), scheme-relative `//host`,
        backslash tricks and control characters, in addition to allauth's checks.
        """
        if not url or not url.startswith("/") or url.startswith(("//", "/\\")):
            return False
        if any(ord(ch) < 32 or ch == "\\" for ch in url):
            return False
        parts = urlsplit(url)
        if parts.scheme or parts.netloc:
            return False
        return bool(super().is_safe_url(url))
