"""Shared fixtures. All data created in tests is synthetic (example.test domains)."""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from typing import Any

import pytest
from allauth.account.models import EmailAddress
from allauth.mfa.models import Authenticator
from allauth.mfa.totp.internal.auth import format_hotp_value, hotp_value
from django.core import mail
from django.core.cache import cache
from django.test import Client

from apps.access.models import RoleAssignment
from apps.access.policy import SESSION_MFA_ATTR
from apps.access.roles import PRIVILEGED_ROLES
from apps.access.services import _sync_staff_flag
from apps.accounts.models import User

PASSWORD = "synthetic-Passw0rd-for-tests"
# Synthetic base32 TOTP secret used for every test authenticator.
TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


def pytest_sessionstart(session: pytest.Session) -> None:
    """In CI's PostgreSQL job, refuse to run on any other database: otherwise the
    PostgreSQL-only tests would silently skip and the job would still pass."""
    import os

    if os.environ.get("IMPACTX_REQUIRE_POSTGRES") == "1":
        from django.db import connection

        if connection.vendor != "postgresql":
            raise pytest.UsageError(
                "IMPACTX_REQUIRE_POSTGRES=1 but the test database is "
                f"{connection.vendor!r}; check DATABASE_URL."
            )


@pytest.fixture(autouse=True)
def _isolate_cache():
    """Rate-limit counters live in the cache; never let them leak between tests."""
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def client() -> Client:
    return Client()


def add_totp(user: User, secret: str = TOTP_SECRET) -> Authenticator:
    """Store the secret exactly as allauth would: encrypted via the MFA adapter."""
    from apps.accounts.secret_box import encrypt

    return Authenticator.objects.create(
        user=user, type=Authenticator.Type.TOTP, data={"secret": encrypt(secret)}
    )


def totp_code(secret: str = TOTP_SECRET, offset_steps: int = 0) -> str:
    counter = int(time.time()) // 30 + offset_steps
    return str(format_hotp_value(hotp_value(secret, counter)))


def fresh_totp_code(user: User) -> str:
    """Current code with allauth's replay marker cleared, so tests can sign the
    same user in more than once within a 30-second step."""
    code = totp_code()
    cache.delete(f"allauth.mfa.totp.used?user={user.pk}&code={code}")
    return code


@pytest.fixture
def make_user(db: Any) -> Callable[..., User]:
    def factory(
        email: str = "founder@example.test",
        *,
        password: str = PASSWORD,
        verified: bool = True,
        roles: tuple[str, ...] = (),
        is_active: bool = True,
        mfa: bool | None = None,
        session_mfa: bool = True,
    ) -> User:
        user = User.objects.create_user(email, password, is_active=is_active)
        EmailAddress.objects.create(user=user, email=email, verified=verified, primary=True)
        for role in roles:
            # Fixture shortcut that bypasses the services (and their audit) on
            # purpose; service behaviour has its own tests.
            RoleAssignment.objects.create(user=user, role=role, reason="test fixture")
        if mfa is None:
            mfa = bool(set(roles) & PRIVILEGED_ROLES)
        if mfa:
            add_totp(user)
        _sync_staff_flag(user)
        user.refresh_from_db()
        if mfa and session_mfa:
            # For service-level tests: behave as if this user's request session
            # had completed MFA. HTTP tests get the real flag from middleware.
            setattr(user, SESSION_MFA_ATTR, True)
        return user

    return factory


def login(client: Client, email: str, password: str = PASSWORD, **extra: Any) -> Any:
    """Sign in through the real allauth views, completing the TOTP step when the
    account has an authenticator (records genuine authentication events)."""
    response = client.post("/account/login/", {"login": email, "password": password}, **extra)
    if response.status_code == 302 and response["Location"].startswith("/account/2fa/authenticate"):
        user = User.objects.get(email=email.lower())
        response = client.post(
            "/account/2fa/authenticate/", {"code": fresh_totp_code(user)}, **extra
        )
    return response


def login_password_only(client: Client, email: str, password: str = PASSWORD, **extra: Any) -> Any:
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
