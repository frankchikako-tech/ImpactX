"""Break-glass MFA reset from the server console.

For when no other administrator can perform a console reset (e.g. the only
administrator lost both their device and their recovery codes). Requires shell
access to a deployed environment, a recorded reason, and confirmation. It removes
the authenticator and recovery codes and ends every session; it grants nothing,
so the user must enrol again before privileged access returns. Audited.
"""

from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand, CommandError, CommandParser

from apps.access.services import MIN_RESET_REASON, _reset_mfa_unchecked
from apps.accounts.models import User
from apps.audit.models import EventType, Outcome
from apps.audit.services import record


class Command(BaseCommand):
    help = "Reset a user's two-step verification after out-of-band identity checks."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("--email", required=True)
        parser.add_argument("--reason", required=True, help="How identity was verified.")
        parser.add_argument("--yes", action="store_true", help="Skip the confirmation prompt.")

    def handle(self, *args: Any, **options: Any) -> None:
        reason: str = options["reason"].strip()
        if len(reason) < MIN_RESET_REASON:
            raise CommandError("--reason must describe how identity was verified (10+ chars).")
        email = User.objects.normalize_email(options["email"]).lower()
        user = User.objects.filter(email=email).first()
        if user is None:
            raise CommandError("No such user.")
        if not options["yes"]:
            answer = input(f"Reset two-step verification for {email}? Type 'reset' to confirm: ")
            if answer.strip() != "reset":
                raise CommandError("Aborted.")
        _reset_mfa_unchecked(user)
        record(
            EventType.MFA_RESET,
            Outcome.SUCCESS,
            target_type="user",
            target_public_id=user.public_id,
            metadata={"via": "cli", "reason_given": True},
        )
        self.stdout.write(self.style.SUCCESS(f"Two-step verification reset for {email}."))
