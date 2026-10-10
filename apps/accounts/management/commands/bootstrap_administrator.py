"""Create (or promote) an administrator from the server console.

This is the only path to the first administrator. It needs shell access to a
deployed environment, prompts for the password interactively (never as an
argument, so it stays out of shell history and process lists), marks the email
address verified because the operator vouches for it, and is audited.
"""

from __future__ import annotations

import getpass
from typing import Any

from allauth.account.models import EmailAddress
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError, CommandParser
from django.db import transaction

from apps.access.roles import Role
from apps.access.services import grant_role_by_system
from apps.accounts.models import User


class Command(BaseCommand):
    help = "Create or promote an ImpactX administrator (interactive password prompt)."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("--email", required=True)
        parser.add_argument("--full-name", default="")

    def handle(self, *args: Any, **options: Any) -> None:
        email = User.objects.normalize_email(options["email"]).lower()
        user = User.objects.filter(email=email).first()
        password: str | None = None
        if user is None:
            password = getpass.getpass("Password: ")
            if password != getpass.getpass("Password (again): "):
                raise CommandError("Passwords do not match.")
            try:
                validate_password(password, User(email=email))
            except ValidationError as exc:
                raise CommandError(" ".join(exc.messages)) from exc
        with transaction.atomic():
            if user is None:
                user = User.objects.create_user(email, password, full_name=options["full_name"])
            EmailAddress.objects.update_or_create(
                user=user, email=email, defaults={"verified": True, "primary": True}
            )
            grant_role_by_system(user, Role.ADMINISTRATOR, reason="bootstrap_administrator")
        self.stdout.write(self.style.SUCCESS(f"{email} is an administrator."))
