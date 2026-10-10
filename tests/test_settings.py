"""Production configuration must fail closed. Each case runs in a fresh interpreter."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from django.conf import settings
from django.core.checks import run_checks
from django.test import override_settings

ROOT = Path(__file__).resolve().parent.parent

VALID_ENV = {
    "DJANGO_SECRET_KEY": "synthetic-test-key-" + "abcdefghijklmnopqrstuvwxyz0123456789",
    "DJANGO_ALLOWED_HOSTS": "impactx.example.test",
    "DATABASE_URL": "postgres://user:pass@db.example.test:5432/impactx",
    "REDIS_URL": "redis://cache.example.test:6379/0",
    "DJANGO_ADMIN_URL_PATH": "staff-console-synthetic",
}

PROBE = (
    "import json, config.settings.production as s;"
    "print(json.dumps({k: getattr(s, k) for k in ["
    "'DEBUG','SECURE_SSL_REDIRECT','SESSION_COOKIE_SECURE','CSRF_COOKIE_SECURE',"
    "'SECURE_HSTS_SECONDS','SESSION_COOKIE_NAME','CSRF_COOKIE_NAME']}))"
)


def load_production(**overrides):
    env = {
        k: v for k, v in os.environ.items() if not k.startswith(("DJANGO_", "DATABASE_", "REDIS_"))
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


@override_settings(DEBUG=True)
def test_deploy_check_flags_debug():
    ids = {m.id for m in run_checks(include_deployment_checks=True)}
    assert "impactx.E001" in ids
