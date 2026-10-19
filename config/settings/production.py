"""Production (and staging) settings.

Fail closed: startup raises ImproperlyConfigured if any mandatory security
setting is missing or unsafe. Staging uses this module with its own
environment variables and IMPACTX_ENVIRONMENT=staging.
"""

from __future__ import annotations

from email.utils import parseaddr

from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.core.validators import validate_email

from apps.accounts.secret_box import validate_keys

from .base import *  # noqa: F403
from .base import (
    ADMIN_URL_PATH,
    BREACHED_PASSWORD_CHECK,
    DATABASES,
    PRIVILEGED_SESSION_IDLE_TIMEOUT,
    SECURITY_NOTIFICATIONS_ENABLED,
    SESSION_IDLE_TIMEOUT,
    SIGNUP_ENABLED,
)
from .env import NON_PRODUCTION_MFA_KEY, env_bool, env_int, env_list, env_required, env_str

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
if not 0 <= ALLAUTH_TRUSTED_PROXY_COUNT <= 3:
    raise ImproperlyConfigured("ALLAUTH_TRUSTED_PROXY_COUNT must be between 0 and 3.")
ACCOUNT_DEFAULT_HTTP_PROTOCOL = "https"

# ------------------------------------------- authenticator-secret encryption (ADR-022)
# No fallback here: production must provide its own keys (newest first).
MFA_ENCRYPTION_KEYS = env_list("IMPACTX_MFA_ENCRYPTION_KEYS")
validate_keys(MFA_ENCRYPTION_KEYS)
if NON_PRODUCTION_MFA_KEY in MFA_ENCRYPTION_KEYS:
    raise ImproperlyConfigured(
        "The non-production MFA encryption key is not allowed in production."
    )
# Reuse of DJANGO_SECRET_KEY is impossible by construction: Fernet keys are exactly
# 44 characters, and DJANGO_SECRET_KEY must be at least 50 (checked above).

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
# Fail closed (ADR-023): either an explicit, real email configuration or an
# explicit "email disabled" mode. Never a silent localhost/placeholder fallback.
EMAIL_DISABLED = env_bool("IMPACTX_EMAIL_DISABLED", False)
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}  # noqa: S104 - values rejected, not bound

if EMAIL_DISABLED:
    if SIGNUP_ENABLED:
        raise ImproperlyConfigured(
            "Registration needs email: IMPACTX_EMAIL_DISABLED forbids signup."
        )
    if SECURITY_NOTIFICATIONS_ENABLED:
        raise ImproperlyConfigured(
            "IMPACTX_EMAIL_DISABLED forbids IMPACTX_SECURITY_NOTIFICATIONS_ENABLED."
        )
    # Any attempt to send raises a clear operational error (never a silent drop).
    MAILERS: dict[str, dict[str, object]] = {
        "default": {"BACKEND": "apps.core.mail.DisabledEmailBackend"}
    }
    DEFAULT_FROM_EMAIL = "email-disabled@invalid"
    # allauth's change notifications are not sent in this mode; AccountAdapter
    # records each one as notify.skipped (reason email_disabled) instead.
else:
    _host = env_required("EMAIL_HOST")
    if _host.lower() in _LOCAL_HOSTS:
        raise ImproperlyConfigured("EMAIL_HOST must be a real mail server, not localhost.")
    DEFAULT_FROM_EMAIL = env_required("DEFAULT_FROM_EMAIL")
    _sender = parseaddr(DEFAULT_FROM_EMAIL)[1]
    try:
        validate_email(_sender)
    except ValidationError:
        raise ImproperlyConfigured("DEFAULT_FROM_EMAIL must be a valid sender address.") from None
    if _sender.rsplit("@", 1)[-1].lower() in _LOCAL_HOSTS:
        raise ImproperlyConfigured("DEFAULT_FROM_EMAIL must not use a local domain.")
    _user = env_str("EMAIL_HOST_USER") or ""
    _password = env_str("EMAIL_HOST_PASSWORD") or ""
    if bool(_user) != bool(_password):
        raise ImproperlyConfigured("Set both EMAIL_HOST_USER and EMAIL_HOST_PASSWORD, or neither.")
    MAILERS = {
        "default": {
            "BACKEND": "django.core.mail.backends.smtp.EmailBackend",
            "OPTIONS": {
                "host": _host,
                "port": env_int("EMAIL_PORT", 587),
                "username": _user,
                "password": _password,
                "use_tls": True,
                "timeout": 10,
            },
        }
    }
SERVER_EMAIL = DEFAULT_FROM_EMAIL
