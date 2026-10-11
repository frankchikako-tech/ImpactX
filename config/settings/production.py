"""Production (and staging) settings.

Fail closed: startup raises ImproperlyConfigured if any mandatory security
setting is missing or unsafe. Staging uses this module with its own
environment variables and IMPACTX_ENVIRONMENT=staging.
"""

from __future__ import annotations

from django.core.exceptions import ImproperlyConfigured

from .base import *  # noqa: F403
from .base import (
    ADMIN_URL_PATH,
    BREACHED_PASSWORD_CHECK,
    DATABASES,
    PRIVILEGED_SESSION_IDLE_TIMEOUT,
    SESSION_IDLE_TIMEOUT,
)
from .env import env_bool, env_int, env_list, env_required, env_str

ENVIRONMENT = env_str("IMPACTX_ENVIRONMENT") or "production"
if ENVIRONMENT not in {"staging", "production"}:
    raise ImproperlyConfigured("IMPACTX_ENVIRONMENT must be 'staging' or 'production'.")

DEBUG = False
if env_bool("DJANGO_DEBUG", False):
    raise ImproperlyConfigured("DJANGO_DEBUG must never be enabled with production settings.")

# ----------------------------------------------------------------- mandatory secrets
SECRET_KEY = env_required("DJANGO_SECRET_KEY")
if len(SECRET_KEY) < 50 or len(set(SECRET_KEY)) < 5 or SECRET_KEY.startswith("django-insecure"):
    raise ImproperlyConfigured("DJANGO_SECRET_KEY is too weak for production.")

# Old keys remain valid for verification only, allowing zero-downtime rotation.
SECRET_KEY_FALLBACKS = env_list("DJANGO_SECRET_KEY_FALLBACKS")

ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS")
if not ALLOWED_HOSTS or "*" in ALLOWED_HOSTS:
    raise ImproperlyConfigured("DJANGO_ALLOWED_HOSTS must list explicit hostnames.")

if not env_str("DATABASE_URL"):
    raise ImproperlyConfigured("DATABASE_URL is required in production.")
if DATABASES["default"]["ENGINE"] != "django.db.backends.postgresql":
    raise ImproperlyConfigured("Production requires PostgreSQL.")
DATABASES["default"].setdefault("OPTIONS", {})
DATABASES["default"]["OPTIONS"].setdefault("sslmode", env_str("DATABASE_SSLMODE") or "require")

if ADMIN_URL_PATH == "admin/":
    raise ImproperlyConfigured("Set DJANGO_ADMIN_URL_PATH to a non-default value in production.")

# Shared cache is required: authentication rate limits must apply across all
# workers. Django's RedisCache does not swallow connection errors, so if Redis is
# down the sensitive endpoints fail with 503 (SharedStoreUnavailableMiddleware)
# instead of silently becoming unlimited.
REDIS_URL = env_required("REDIS_URL")
if not REDIS_URL.startswith("rediss://") and not env_bool("REDIS_ALLOW_PLAINTEXT", False):
    raise ImproperlyConfigured(
        "REDIS_URL must use TLS (rediss://). Set REDIS_ALLOW_PLAINTEXT=true only for a "
        "Redis reachable solely on a private network, and record that in DECISIONS.md."
    )
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": REDIS_URL,
        "OPTIONS": {"socket_connect_timeout": 2, "socket_timeout": 2},
    }
}

# Number of reverse proxies we control that append to X-Forwarded-For. Leave 0
# unless the platform documents exactly how many hops it adds; a wrong value lets
# clients spoof their IP and evade rate limits.
ALLAUTH_TRUSTED_PROXY_COUNT = env_int("ALLAUTH_TRUSTED_PROXY_COUNT", 0)
ACCOUNT_DEFAULT_HTTP_PROTOCOL = "https"

# --------------------------------------------------------- Phase 2b guard rails
if SESSION_IDLE_TIMEOUT <= 0 or PRIVILEGED_SESSION_IDLE_TIMEOUT <= 0:
    raise ImproperlyConfigured("Idle timeouts must be positive in production.")
if PRIVILEGED_SESSION_IDLE_TIMEOUT > SESSION_IDLE_TIMEOUT:
    raise ImproperlyConfigured("The privileged idle timeout may not exceed the general one.")
if BREACHED_PASSWORD_CHECK not in {"off", "hibp"}:
    raise ImproperlyConfigured("IMPACTX_BREACHED_PASSWORD_CHECK must be 'off' or 'hibp'.")

# ------------------------------------------------------------------ transport security
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = env_int("DJANGO_HSTS_SECONDS", 60 * 60 * 24 * 365)
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = env_bool("DJANGO_HSTS_PRELOAD", False)  # opt in once domain is final
# Preload-list submission is hard to reverse, so it is deliberately off until the
# production domain and all subdomains are confirmed HTTPS-only (ADR-008).
# Only that one check is silenced, and only while preload is disabled.
SILENCED_SYSTEM_CHECKS = [] if SECURE_HSTS_PRELOAD else ["security.W021"]

# Only trust X-Forwarded-Proto when explicitly told a trusted proxy sets it;
# trusting it otherwise lets clients spoof HTTPS.
if env_bool("DJANGO_TRUST_PROXY_SSL_HEADER", False):
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
# __Host- prefix: browser enforces Secure, Path=/ and no Domain attribute.
SESSION_COOKIE_NAME = "__Host-impactx_session"
CSRF_COOKIE_NAME = "__Host-impactx_csrf"

# --------------------------------------------------------------------------- statics
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"},
}

# ---------------------------------------------------------------------------- email
# Transactional email is not used until Phase 2 (account verification). The
# provider choice and credentials are pending; see docs/DECISIONS.md.
MAILERS = {
    "default": {
        "BACKEND": "django.core.mail.backends.smtp.EmailBackend",
        "OPTIONS": {
            "host": env_str("EMAIL_HOST") or "localhost",
            "port": env_int("EMAIL_PORT", 587),
            "username": env_str("EMAIL_HOST_USER") or "",
            "password": env_str("EMAIL_HOST_PASSWORD") or "",
            "use_tls": True,
            "timeout": 10,
        },
    }
}
DEFAULT_FROM_EMAIL = env_str("DEFAULT_FROM_EMAIL") or "no-reply@localhost"
SERVER_EMAIL = DEFAULT_FROM_EMAIL
