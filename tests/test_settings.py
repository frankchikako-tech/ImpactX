"""Production configuration must fail closed. Each case runs in a fresh interpreter."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from django.conf import settings
from django.core.checks import run_checks
from django.test import override_settings

from config.settings.env import NON_PRODUCTION_MFA_KEY

ROOT = Path(__file__).resolve().parent.parent

# Generated per test run: no encryption key is ever committed.
TEST_MFA_KEY = Fernet.generate_key().decode()
OLD_MFA_KEY = Fernet.generate_key().decode()

VALID_ENV = {
    "DJANGO_SECRET_KEY": "synthetic-test-key-" + "abcdefghijklmnopqrstuvwxyz0123456789",
    "DJANGO_ALLOWED_HOSTS": "impactx.example.test",
    "DATABASE_URL": "postgres://user:pass@db.example.test:5432/impactx",
    "REDIS_URL": "rediss://cache.example.test:6380/0",
    "DJANGO_ADMIN_URL_PATH": "staff-console-synthetic",
    "IMPACTX_MFA_ENCRYPTION_KEYS": TEST_MFA_KEY,
    "EMAIL_HOST": "smtp.example.test",
    "DEFAULT_FROM_EMAIL": "ImpactX Team <no-reply@impactx.example.test>",
}

PROBE = (
    "import json, config.settings.production as s;"
    "print(json.dumps({k: getattr(s, k) for k in ["
    "'DEBUG','SECURE_SSL_REDIRECT','SESSION_COOKIE_SECURE','CSRF_COOKIE_SECURE',"
    "'SECURE_HSTS_SECONDS','SESSION_COOKIE_NAME','CSRF_COOKIE_NAME']}))"
)


def load_production(**overrides):
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(
            ("DJANGO_", "DATABASE_", "REDIS_", "IMPACTX_", "ALLAUTH_", "EMAIL_", "DEFAULT_FROM_")
        )
    }
    env.update(VALID_ENV)
    for key, value in overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return subprocess.run(  # noqa: S603 - fixed interpreter and arguments
        [sys.executable, "-c", PROBE],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_valid_production_config_loads_with_secure_defaults():
    result = load_production()
    assert result.returncode == 0, result.stderr
    values = json.loads(result.stdout)
    assert values["DEBUG"] is False
    assert values["SECURE_SSL_REDIRECT"] is True
    assert values["SESSION_COOKIE_SECURE"] is True
    assert values["CSRF_COOKIE_SECURE"] is True
    assert values["SECURE_HSTS_SECONDS"] >= 31536000
    assert values["SESSION_COOKIE_NAME"].startswith("__Host-")
    assert values["CSRF_COOKIE_NAME"].startswith("__Host-")


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"DJANGO_SECRET_KEY": None}, "DJANGO_SECRET_KEY"),
        ({"DJANGO_SECRET_KEY": "too-short"}, "too weak"),
        ({"DJANGO_SECRET_KEY": "django-insecure-" + "x" * 60}, "too weak"),
        ({"DJANGO_ALLOWED_HOSTS": None}, "DJANGO_ALLOWED_HOSTS"),
        ({"DJANGO_ALLOWED_HOSTS": "*"}, "DJANGO_ALLOWED_HOSTS"),
        ({"DATABASE_URL": None}, "DATABASE_URL"),
        ({"DATABASE_URL": "sqlite:///db.sqlite3"}, "PostgreSQL"),
        ({"REDIS_URL": None}, "REDIS_URL"),
        ({"DJANGO_ADMIN_URL_PATH": None}, "DJANGO_ADMIN_URL_PATH"),
        ({"DJANGO_DEBUG": "true"}, "DJANGO_DEBUG"),
        ({"IMPACTX_ENVIRONMENT": "dev"}, "IMPACTX_ENVIRONMENT"),
        ({"REDIS_URL": "redis://cache.example.test:6379/0"}, "TLS"),
        ({"IMPACTX_SESSION_IDLE_TIMEOUT_SECONDS": "0"}, "Idle timeouts"),
        ({"IMPACTX_PRIVILEGED_IDLE_TIMEOUT_SECONDS": "7200"}, "privileged idle timeout"),
        ({"IMPACTX_BREACHED_PASSWORD_CHECK": "sometimes"}, "IMPACTX_BREACHED_PASSWORD_CHECK"),
        # Phase 2c: authenticator-secret encryption keys
        ({"IMPACTX_MFA_ENCRYPTION_KEYS": None}, "at least one key"),
        ({"IMPACTX_MFA_ENCRYPTION_KEYS": "not-a-fernet-key"}, "not a valid Fernet key"),
        ({"IMPACTX_MFA_ENCRYPTION_KEYS": NON_PRODUCTION_MFA_KEY}, "non-production MFA"),
        ({"ALLAUTH_TRUSTED_PROXY_COUNT": "5"}, "between 0 and 3"),
        ({"ALLAUTH_TRUSTED_PROXY_COUNT": "-1"}, "between 0 and 3"),
        # Phase 2c: email must be explicit
        ({"EMAIL_HOST": None}, "EMAIL_HOST"),
        ({"EMAIL_HOST": "localhost"}, "not localhost"),
        ({"DEFAULT_FROM_EMAIL": None}, "DEFAULT_FROM_EMAIL"),
        ({"DEFAULT_FROM_EMAIL": "not an address"}, "valid sender"),
        ({"DEFAULT_FROM_EMAIL": "no-reply@localhost"}, "local domain"),
        ({"EMAIL_HOST_USER": "relay-user"}, "both EMAIL_HOST_USER"),
        (
            {"IMPACTX_EMAIL_DISABLED": "true", "IMPACTX_SIGNUP_ENABLED": "true"},
            "forbids signup",
        ),
        (
            {"IMPACTX_EMAIL_DISABLED": "true", "IMPACTX_SECURITY_NOTIFICATIONS_ENABLED": "true"},
            "forbids IMPACTX_SECURITY_NOTIFICATIONS_ENABLED",
        ),
    ],
)
def test_production_refuses_unsafe_configuration(overrides, message):
    result = load_production(**overrides)
    assert result.returncode != 0
    assert "ImproperlyConfigured" in result.stderr
    assert message in result.stderr


def test_argon2_is_primary_hasher_outside_tests():
    from config.settings import base

    assert base.PASSWORD_HASHERS[0] == "django.contrib.auth.hashers.Argon2PasswordHasher"


def test_session_and_csrf_cookies_are_http_only():
    assert settings.SESSION_COOKIE_HTTPONLY is True
    assert settings.CSRF_COOKIE_HTTPONLY is True
    assert settings.SESSION_COOKIE_SAMESITE == "Lax"


def test_request_size_limits_are_set():
    assert settings.DATA_UPLOAD_MAX_MEMORY_SIZE <= 2 * 1024 * 1024
    assert settings.DATA_UPLOAD_MAX_NUMBER_FIELDS <= 1000


def test_ai_is_disabled_by_default():
    assert settings.AI_PROVIDER == "disabled"


def test_plaintext_redis_allowed_only_with_explicit_opt_in():
    result = load_production(
        REDIS_URL="redis://cache.example.test:6379/0", REDIS_ALLOW_PLAINTEXT="true"
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.django_db
@override_settings(DEBUG=True)
def test_deploy_check_flags_debug():
    ids = {m.id for m in run_checks(include_deployment_checks=True)}
    assert "impactx.E001" in ids


# ------------------------------------------------- Phase 2: identity settings


def test_registration_is_disabled_by_default():
    from config.settings import base

    assert base.SIGNUP_ENABLED is False


def test_authentication_settings_are_secure():
    assert settings.AUTHENTICATION_BACKENDS == [
        "allauth.account.auth_backends.AuthenticationBackend"
    ]
    assert settings.ACCOUNT_EMAIL_VERIFICATION == "mandatory"
    assert settings.ACCOUNT_PREVENT_ENUMERATION is True
    assert settings.ACCOUNT_EMAIL_UNKNOWN_ACCOUNTS is False
    assert settings.ACCOUNT_LOGOUT_ON_GET is False
    assert settings.ACCOUNT_LOGIN_ON_PASSWORD_RESET is False
    assert settings.ACCOUNT_SESSION_REMEMBER is False
    assert settings.PASSWORD_RESET_TIMEOUT <= 60 * 60
    assert settings.SESSION_COOKIE_AGE <= 12 * 60 * 60
    assert settings.ALLAUTH_TRUSTED_PROXY_COUNT == 0


def test_rate_limits_cover_sensitive_actions_with_one_rate_per_source():
    limits = settings.ACCOUNT_RATE_LIMITS
    for action in (
        "login",
        "login_failed",
        "signup",
        "reset_password",
        "reset_password_from_key",
        "confirm_email",
        "change_password",
    ):
        assert limits.get(action), f"no rate limit for {action}"
    for action, spec in limits.items():
        sources = [part.split("/")[2] if part.count("/") == 2 else "ip" for part in spec.split(",")]
        # allauth shares one counter per (action, source); duplicates double-count.
        assert len(sources) == len(set(sources)), f"{action} has two rates for one source"
    assert "/key" in limits["login_failed"], "per-account limit required"
    assert "/ip" in limits["login_failed"], "per-IP limit required"


def test_admin_is_the_restricted_impactx_site():
    from django.contrib import admin

    from apps.access.admin_site import ImpactXAdminSite

    assert isinstance(admin.site, ImpactXAdminSite)
    assert settings.INSTALLED_APPS[0] == "apps.accounts", "createsuperuser override must win"


# --------------------------------------------- Phase 2b: privileged hardening


def test_mfa_settings_are_secure():
    assert settings.MFA_SUPPORTED_TYPES == ["totp"], "allauth's reversible recovery codes off"
    assert settings.MFA_TRUST_ENABLED is False, "no 'trust this browser' MFA skip"
    assert settings.MFA_TOTP_TOLERANCE == 0
    assert getattr(settings, "MFA_TOTP_INSECURE_BYPASS_CODE", None) is None
    assert settings.MFA_STEP_UP_MAX_AGE <= 5 * 60
    assert settings.MFA_FORMS["authenticate"] == "apps.accounts.mfa.AuthenticateForm"


def test_new_features_default_to_safe_values():
    from config.settings import base

    assert base.BREACHED_PASSWORD_CHECK == "off", "no external calls unless approved (D11)"
    assert base.SECURITY_NOTIFICATIONS_ENABLED is False, "no emails until D4"
    assert 0 < base.PRIVILEGED_SESSION_IDLE_TIMEOUT <= base.SESSION_IDLE_TIMEOUT


def test_middleware_order_supports_idle_timeout_and_mfa_flag():
    order = settings.MIDDLEWARE
    for dependency in (
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware",
        "allauth.account.middleware.AccountMiddleware",
        "django.contrib.messages.middleware.MessageMiddleware",
    ):
        assert order.index(dependency) < order.index(
            "apps.accounts.middleware.IdleTimeoutMiddleware"
        )
        assert order.index(dependency) < order.index(
            "apps.access.middleware.PrivilegedSessionMiddleware"
        )


# ------------------------------------------------- Phase 2c: keys and email


def test_multiple_keys_are_accepted_for_rotation():
    result = load_production(IMPACTX_MFA_ENCRYPTION_KEYS=f"{TEST_MFA_KEY},{OLD_MFA_KEY}")
    assert result.returncode == 0, result.stderr


def test_explicit_email_disabled_mode_loads_without_email_settings():
    result = load_production(
        IMPACTX_EMAIL_DISABLED="true", EMAIL_HOST=None, DEFAULT_FROM_EMAIL=None
    )
    assert result.returncode == 0, result.stderr


EMAIL_PROBE = (
    "import json, config.settings.production as s;"
    "print(json.dumps({'backend': s.MAILERS['default']['BACKEND'],"
    "'disabled': s.EMAIL_DISABLED, 'signup': s.SIGNUP_ENABLED,"
    "'notify': s.SECURITY_NOTIFICATIONS_ENABLED}))"
)


def _probe(script: str, **overrides: str | None) -> dict[str, object]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(
            ("DJANGO_", "DATABASE_", "REDIS_", "IMPACTX_", "ALLAUTH_", "EMAIL_", "DEFAULT_FROM_")
        )
    }
    env.update(VALID_ENV)
    for key, value in overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    result = subprocess.run(  # noqa: S603 - fixed interpreter and arguments
        [sys.executable, "-c", script],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    loaded: dict[str, object] = json.loads(result.stdout)
    return loaded


def test_email_disabled_mode_wires_the_refusing_backend_and_keeps_signup_closed():
    values = _probe(
        EMAIL_PROBE, IMPACTX_EMAIL_DISABLED="true", EMAIL_HOST=None, DEFAULT_FROM_EMAIL=None
    )
    assert values == {
        "backend": "apps.core.mail.DisabledEmailBackend",
        "disabled": True,
        "signup": False,
        "notify": False,
    }


def test_configured_email_mode_uses_smtp():
    values = _probe(EMAIL_PROBE)
    assert values["backend"] == "django.core.mail.backends.smtp.EmailBackend"
    assert values["disabled"] is False


def test_key_values_never_appear_in_configuration_errors():
    result = load_production(IMPACTX_MFA_ENCRYPTION_KEYS="sensitive-looking-value-123")
    assert result.returncode != 0
    assert "sensitive-looking-value-123" not in result.stderr
