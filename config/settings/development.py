"""Local development settings. Never use these in any shared or deployed environment."""

from __future__ import annotations

from .base import *  # noqa: F403
from .env import env_list, env_str

ENVIRONMENT = "development"
DEBUG = True

# A clearly-labelled, development-only key so `runserver` works out of the box.
# Production refuses to start without its own DJANGO_SECRET_KEY.
SECRET_KEY = env_str("DJANGO_SECRET_KEY") or "django-insecure-development-only-key-never-deploy"

ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", ["localhost", "127.0.0.1", "[::1]"])

MAILERS = {"default": {"BACKEND": "django.core.mail.backends.console.EmailBackend"}}

# Local email goes to the console, so security notifications can be exercised.
SECURITY_NOTIFICATIONS_ENABLED = True
