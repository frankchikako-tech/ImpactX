"""Settings for the automated test suite.

Security middleware and headers stay identical to base so tests exercise the
real configuration. Only speed-related settings differ.
"""

from __future__ import annotations

from .base import *  # noqa: F403
from .env import env_str

ENVIRONMENT = "test"
DEBUG = False

SECRET_KEY = "test-only-secret-key-not-for-any-real-environment-0123456789abcdef"  # noqa: S105
ALLOWED_HOSTS = ["testserver", "localhost"]

# CI sets DATABASE_URL to PostgreSQL; locally an in-memory SQLite database is used.
if not env_str("DATABASE_URL"):
    DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}

# Fast hashing for tests only. Production hashers are asserted in tests/test_settings.py.
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]

MAILERS = {"default": {"BACKEND": "django.core.mail.backends.locmem.EmailBackend"}}

STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.InMemoryStorage"},
    "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"},
}

# Serve static files from app/static directories as in development; deployed
# environments serve the collectstatic output instead.
WHITENOISE_AUTOREFRESH = True
WHITENOISE_USE_FINDERS = True

SECURITY_NOTIFICATIONS_ENABLED = True
