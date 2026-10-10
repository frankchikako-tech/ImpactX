"""Disabled. Superusers bypass the ImpactX role model; use bootstrap_administrator."""

from typing import Any

from django.core.management.base import BaseCommand, CommandError, CommandParser


class Command(BaseCommand):
    help = "Disabled in ImpactX. Use `manage.py bootstrap_administrator` instead."

    def add_arguments(self, parser: CommandParser) -> None:
        # Accept Django's usual flags so scripts get the explanation, not a usage error.
        parser.add_argument("--noinput", "--no-input", action="store_true")
        parser.add_argument("--email")
        parser.add_argument("--username")
        parser.add_argument("--database")

    def handle(self, *args: Any, **options: Any) -> None:
        raise CommandError(
            "createsuperuser is disabled: superuser accounts bypass role-based access "
            "control. Use `manage.py bootstrap_administrator --email <address>`."
        )
