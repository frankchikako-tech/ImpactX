"""Remove expired and dead sessions plus their stale tracking rows (ADR-019).

  manage.py purge_sessions            # purge
  manage.py purge_sessions --dry-run  # report counts only

What it removes:
* expired Django sessions (same effect as `clearsessions` for the DB backend);
* allauth UserSession rows whose session no longer exists;
* sessions that still exist but can no longer authenticate (password changed,
  account suspended, user deleted), together with their UserSession row.

Active sessions are never touched. Safe to run repeatedly (idempotent). No
scheduler is configured yet; see docs/OPERATIONS.md §13.
"""

from __future__ import annotations

from importlib import import_module
from typing import Any

from allauth.usersessions.models import UserSession
from django.conf import settings
from django.contrib.sessions.models import Session
from django.core.management.base import BaseCommand, CommandParser
from django.utils import timezone

from apps.audit.models import EventType, Outcome
from apps.audit.services import record


class Command(BaseCommand):
    help = "Purge expired/dead sessions and stale user-session records."

    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("--dry-run", action="store_true", help="Report counts only.")

    def handle(self, *args: Any, **options: Any) -> None:
        dry_run: bool = options["dry_run"]
        engine = import_module(settings.SESSION_ENGINE)
        counts = {"expired": 0, "stale_records": 0, "unusable": 0}

        expired = Session.objects.filter(expire_date__lt=timezone.now())
        counts["expired"] = expired.count()
        if not dry_run:
            engine.SessionStore.clear_expired()

        for tracked in UserSession.objects.iterator():
            store = engine.SessionStore()
            session_exists = store.exists(tracked.session_key)
            if not session_exists:
                counts["stale_records"] += 1
                if not dry_run:
                    tracked.delete()
                continue
            if dry_run:
                from allauth.core.internal.sessionkit import get_session_user

                if not get_session_user(engine.SessionStore(tracked.session_key)):
                    counts["unusable"] += 1
                continue
            # UserSession.purge() deletes the record when the session can no
            # longer resolve a user; the session row itself is then dead too.
            if tracked.purge():
                counts["unusable"] += 1
                store.delete(tracked.session_key)

        summary = ", ".join(f"{k}={v}" for k, v in counts.items())
        if dry_run:
            self.stdout.write(f"Dry run: {summary}")
            return
        record(EventType.SESSIONS_PURGED, Outcome.SUCCESS, metadata=counts)
        self.stdout.write(self.style.SUCCESS(f"Purged: {summary}"))
