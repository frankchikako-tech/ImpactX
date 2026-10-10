"""Shared fixtures. All data created in tests is synthetic (example.test domains)."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import pytest
from allauth.account.models import EmailAddress
from django.core import mail
from django.core.cache import cache
from django.test import Client

from apps.access.models import RoleAssignment
from apps.access.services import _sync_staff_flag
from apps.accounts.models import User

PASSWORD = "synthetic-Passw0rd-for-tests"


@pytest.fixture(autouse=True)
def _isolate_cache():
    """Rate-limit counters live in the cache; never let them leak between tests."""
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def client() -> Client:
    return Client()


@pytest.fixture
def make_user(db: Any) -> Callable[..., User]:
    def factory(
        email: str = "founder@example.test",
        *,
        password: str = PASSWORD,
        verified: bool = True,
        roles: tuple[str, ...] = (),
        is_active: bool = True,
    ) -> User:
        user = User.objects.create_user(email, password, is_active=is_active)
        EmailAddress.objects.create(user=user, email=email, verified=verified, primary=True)
        for role in roles:
            # Fixture shortcut that bypasses the services (and their audit) on
            # purpose; service behaviour has its own tests.
            RoleAssignment.objects.create(user=user, role=role, reason="test fixture")
        _sync_staff_flag(user)
        user.refresh_from_db()
        return user

    return factory


def login(client: Client, email: str, password: str = PASSWORD, **extra: Any) -> Any:
    """Sign in through the real allauth view (records a genuine authentication,
    which reauthentication checks rely on)."""
    return client.post("/account/login/", {"login": email, "password": password}, **extra)


def is_logged_in(client: Client) -> bool:
    return "_auth_user_id" in client.session


def last_email_link(pattern: str) -> str:
    assert mail.outbox, "expected an email to have been sent"
    body = str(mail.outbox[-1].body)
    match = re.search(pattern, body)
    assert match, f"no link matching {pattern!r} in email body"
    return match.group(0)


def normalise(html: bytes) -> str:
    """Strip per-request values (CSRF tokens, request IDs) for response comparison."""
    text = html.decode()
    text = re.sub(r'name="csrfmiddlewaretoken" value="[^"]+"', 'name="csrfmiddlewaretoken"', text)
    return re.sub(r"Reference: [A-Za-z0-9_-]+", "Reference:", text)
