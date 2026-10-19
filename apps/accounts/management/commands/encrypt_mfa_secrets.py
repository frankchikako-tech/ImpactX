"""Check, encrypt or re-key stored authenticator secrets (ADR-022).

  manage.py encrypt_mfa_secrets --check    # report only; exit 1 if action needed
  manage.py encrypt_mfa_secrets            # encrypt any legacy plaintext secrets
  manage.py encrypt_mfa_secrets --rotate   # also re-encrypt all under the newest key

Never prints secrets or keys. Audited.
"""

from __future__ import annotations

from typing import Any

from allauth.mfa.models import Authenticator
from django.core.management.base import BaseCommand, CommandError, CommandParser

from apps.accounts.secret_box import migrate_stored_secrets
from apps.audit.models import EventType, Outcome
from apps.audit.services import record


class Command(BaseCommand):
    help = "Encrypt or re-key stored TOTP secrets. Prints counts only."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("--check", action="store_true", help="Report only; change nothing.")
        parser.add_argument(
            "--rotate", action="store_true", help="Re-encrypt under the newest key."
        )

    def handle(self, *args: Any, **options: Any) -> None:
        counts = migrate_stored_secrets(
            Authenticator.objects.all(), rotate_keys=options["rotate"], dry_run=options["check"]
        )
        summary = ", ".join(f"{k}={v}" for k, v in counts.items())
        if options["check"]:
            self.stdout.write(f"Dry run: {summary}")
            if counts["encrypted"] or counts["unreadable"]:
                raise CommandError("Action needed: plaintext or unreadable secrets present.")
            return
        record(
            EventType.MFA_SECRETS_MAINTAINED,
            Outcome.FAILURE if counts["unreadable"] else Outcome.SUCCESS,
            metadata={**counts, "rotate": options["rotate"]},
        )
        self.stdout.write(self.style.SUCCESS(f"Done: {summary}"))
        if counts["unreadable"]:
            raise CommandError("Some secrets could not be decrypted with the configured keys.")
