"""Settings shared by every environment.

Environment modules (development, test, production) import from here and
override only what differs. Secure behaviour is the default; development
relaxes only what local HTTP requires.
"""

from __future__ import annotations

from pathlib import Path

import dj_database_url
import django_stubs_ext
from django.utils.csp import CSP

from .env import NON_PRODUCTION_MFA_KEY, env_bool, env_int, env_list, env_str

# Allows generic annotations such as admin.ModelAdmin[User] at runtime.
django_stubs_ext.monkeypatch()

BASE_DIR = Path(__file__).resolve().parent.parent.parent

ENVIRONMENT = "base"  # overridden by each environment module
DEBUG = False

SECRET_KEY: str = env_str("DJANGO_SECRET_KEY") or ""
ALLOWED_HOSTS: list[str] = env_list("DJANGO_ALLOWED_HOSTS")
CSRF_TRUSTED_ORIGINS: list[str] = env_list("DJANGO_CSRF_TRUSTED_ORIGINS")

# --------------------------------------------------------------------------- apps
INSTALLED_APPS = [
    # First so its management commands override Django's (createsuperuser is
    # disabled in favour of bootstrap_administrator).
    "apps.accounts",
    "apps.access.admin_config.ImpactXAdminConfig",  # replaces django.contrib.admin
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "whitenoise.runserver_nostatic",
    "django.contrib.staticfiles",
    "allauth",
    "allauth.account",
    "allauth.mfa",
    "allauth.usersessions",
    # ImpactX modules — see docs/ARCHITECTURE.md for boundaries.
    "apps.core",
    "apps.access",
    "apps.audit",
    "apps.public",
    "apps.ai",
]

MIDDLEWARE = [
    "apps.core.middleware.RequestIDMiddleware",
    "apps.core.middleware.SharedStoreUnavailableMiddleware",
    "apps.core.middleware.EmailAvailabilityMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.middleware.csp.ContentSecurityPolicyMiddleware",
    "apps.core.middleware.SecurityHeadersMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "allauth.account.middleware.AccountMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    # After sessions, auth, allauth and messages (they use all four).
    "apps.accounts.middleware.IdleTimeoutMiddleware",
    "apps.access.middleware.PrivilegedSessionMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.template.context_processors.csp",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "apps.core.context_processors.site",
                "apps.access.context_processors.staff_nav",
            ],
        },
    },
]

# ----------------------------------------------------------------------- database
DATABASES = {
    "default": dj_database_url.parse(
        env_str("DATABASE_URL") or f"sqlite:///{BASE_DIR / 'db.sqlite3'}",
        conn_max_age=env_int("DATABASE_CONN_MAX_AGE", 60),
        conn_health_checks=True,
    )
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# -------------------------------------------------------------------------- cache
CACHES: dict[str, dict[str, object]] = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "impactx-default",
    }
}

# ------------------------------------------------------------------ authentication
AUTH_USER_MODEL = "accounts.User"

# allauth's backend only. It authenticates by email, runs a dummy hash for unknown
# addresses (timing equalisation) and inherits ModelBackend's is_active checks.
AUTHENTICATION_BACKENDS = ["allauth.account.auth_backends.AuthenticationBackend"]

LOGIN_URL = "account_login"
LOGIN_REDIRECT_URL = "accounts:dashboard"

# Public self-registration. Off unless explicitly enabled (ADR-012).
SIGNUP_ENABLED = env_bool("IMPACTX_SIGNUP_ENABLED", False)

# Password reset links: single use (bound to the password hash and last login)
# and valid for one hour.
PASSWORD_RESET_TIMEOUT = 60 * 60

# Argon2id first (OWASP recommendation); others retained only to verify and
# transparently upgrade legacy hashes.
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher",
    "django.contrib.auth.hashers.ScryptPasswordHasher",
]

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": 12},
    },
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "apps.accounts.validators.ContextWordsValidator"},
    {"NAME": "apps.accounts.breached.BreachedPasswordValidator"},
    # No composition rules (ASVS V6.2.5): Django's NumericPasswordValidator is
    # deliberately not used. Length, common-password and context checks apply.
]

# ------------------------------------------------------------------------ allauth
ACCOUNT_ADAPTER = "apps.accounts.adapter.AccountAdapter"
ACCOUNT_LOGIN_METHODS = {"email"}
ACCOUNT_SIGNUP_FIELDS = ["email*", "password1*", "password2*"]
ACCOUNT_USER_MODEL_USERNAME_FIELD = None
ACCOUNT_UNIQUE_EMAIL = True
ACCOUNT_EMAIL_VERIFICATION = "mandatory"  # no sign-in until the address is verified
ACCOUNT_EMAIL_CONFIRMATION_EXPIRE_DAYS = 1
ACCOUNT_CHANGE_EMAIL = True  # one address per account; changes are re-verified
ACCOUNT_LOGIN_ON_EMAIL_CONFIRMATION = False
ACCOUNT_LOGIN_ON_PASSWORD_RESET = False
ACCOUNT_LOGOUT_ON_GET = False  # logout is POST-only (CSRF protected)
# Changing the password invalidates every other session through Django's session
# auth hash; the session that made the change stays signed in.
ACCOUNT_LOGOUT_ON_PASSWORD_CHANGE = False
ACCOUNT_SESSION_REMEMBER = False  # no "remember me"; sessions end with the browser or 12 h
ACCOUNT_PREVENT_ENUMERATION = True
ACCOUNT_EMAIL_UNKNOWN_ACCOUNTS = False  # don't email arbitrary addresses (mail-bomb vector)
ACCOUNT_EMAIL_NOTIFICATIONS = True  # notify users of password and email changes
ACCOUNT_REAUTHENTICATION_REQUIRED = True
ACCOUNT_REAUTHENTICATION_TIMEOUT = 5 * 60
ACCOUNT_PASSWORD_INPUT_RENDER_VALUE = False
ACCOUNT_EMAIL_SUBJECT_PREFIX = "[ImpactX] "
ACCOUNT_DEFAULT_HTTP_PROTOCOL = "http"  # production overrides to https

# Layered limits (per source IP and per account identifier). Counters live in the
# default cache: Redis in staging and production.
#
# NOTE: allauth keys counters by action and source, not by rate, so two rates with
# the same source (e.g. "10/m/ip,30/h/ip") share one history and double-count. Use
# at most one rate per source per action (enforced in tests/test_settings.py).
#
# Per-account limits are deliberately short-windowed so an attacker cannot lock a
# victim out for long, and a completed password reset clears that account's
# failed-login counter.
ACCOUNT_RATE_LIMITS = {
    "login": "30/m/ip",
    "login_failed": "10/m/ip,8/15m/key",
    "signup": "10/h/ip",
    "reset_password": "10/h/ip,3/h/key",
    "reset_password_from_key": "20/h/ip",
    "confirm_email": "1/3m/key",
    "change_password": "5/m/user",
    "manage_email": "10/m/user",
    "reauthenticate": "10/m/user",
}
# Only trust X-Forwarded-For hops that our own infrastructure adds (prod setting).
ALLAUTH_TRUSTED_PROXY_COUNT = 0

# ---------------------------------------------------------- multi-factor (ADR-018)
# TOTP via allauth; recovery codes are ImpactX's own (hashed, single use), so
# allauth's seed-derived recovery codes are not enabled. No WebAuthn yet.
MFA_ADAPTER = "apps.accounts.mfa.MFAAdapter"
MFA_SUPPORTED_TYPES = ["totp"]
MFA_FORMS = {
    "authenticate": "apps.accounts.mfa.AuthenticateForm",
    "reauthenticate": "apps.accounts.mfa.ReauthenticateForm",
}
MFA_TOTP_ISSUER = "ImpactX"
MFA_TOTP_TOLERANCE = 0  # current 30 s step only; used codes are blocked for that step
MFA_TRUST_ENABLED = False  # no "trust this browser": every sign-in needs the second factor
MFA_PASSKEY_LOGIN_ENABLED = False
# MFA counts as fresh for privileged actions for this long (step-up window).
MFA_STEP_UP_MAX_AGE = 5 * 60
RECOVERY_CODE_COUNT = 10
# Fernet keys for authenticator secrets at rest (ADR-022), newest first. Separate
# from SECRET_KEY. Production requires real keys; elsewhere a clearly labelled
# non-production key is used when none are set.
MFA_ENCRYPTION_KEYS: list[str] = env_list("IMPACTX_MFA_ENCRYPTION_KEYS") or [NON_PRODUCTION_MFA_KEY]

# ---------------------------------------------------------- sessions (ADR-019)
USERSESSIONS_TRACK_ACTIVITY = False  # sessions are recorded at sign-in, not on every request
# Server-side idle timeout. Defaults follow NIST SP 800-63B AAL2 (30 min) and a
# stricter window for privileged roles. 0 disables (not allowed in production).
SESSION_IDLE_TIMEOUT = env_int("IMPACTX_SESSION_IDLE_TIMEOUT_SECONDS", 30 * 60)
PRIVILEGED_SESSION_IDLE_TIMEOUT = env_int("IMPACTX_PRIVILEGED_IDLE_TIMEOUT_SECONDS", 15 * 60)

# ----------------------------------------------------- breached passwords (ADR-020)
# "off" (default) or "hibp" (Have I Been Pwned k-anonymity range API; only the
# first 5 hex chars of the SHA-1 leave the server). Enabling sends requests to a
# third party and requires the D11 approval recorded in DECISIONS.md.
BREACHED_PASSWORD_CHECK = env_str("IMPACTX_BREACHED_PASSWORD_CHECK") or "off"
BREACHED_PASSWORD_TIMEOUT = 2.0
BREACHED_PASSWORD_MAX_LOOKUPS_PER_MINUTE = env_int("IMPACTX_BREACHED_PASSWORD_MAX_LOOKUPS", 60)

# --------------------------------------------- security notifications (ADR-021)
# Emails to users about new-source sign-ins, lockouts and MFA changes. Off unless an
# approved, configured email provider exists (D4). Events are audited either way.
SECURITY_NOTIFICATIONS_ENABLED = env_bool("IMPACTX_SECURITY_NOTIFICATIONS_ENABLED", False)

# Explicit "no email" mode (ADR-023). Production requires either this or a real
# email configuration. Development and tests always have a local email backend.
EMAIL_DISABLED = False

# ----------------------------------------------------------------------- sessions
SESSION_ENGINE = "django.contrib.sessions.backends.db"
SESSION_COOKIE_AGE = 60 * 60 * 12  # 12 hours absolute lifetime
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_EXPIRE_AT_BROWSER_CLOSE = False

# Flash messages live in the session, so no extra (unprefixed) cookie is set.
MESSAGE_STORAGE = "django.contrib.messages.storage.session.SessionStorage"

CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_FAILURE_VIEW = "apps.core.views.csrf_failure"

# ----------------------------------------------------------------- security headers
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"

# Strict CSP: only same-origin resources, no inline script, no third parties.
# Inline <script>/<style> must carry the per-request nonce if ever required.
SECURE_CSP = {
    "default-src": [CSP.NONE],
    "script-src": [CSP.SELF, CSP.NONCE],
    "style-src": [CSP.SELF, CSP.NONCE],
    "img-src": [CSP.SELF, "data:"],
    "font-src": [CSP.SELF],
    "connect-src": [CSP.SELF],
    "manifest-src": [CSP.SELF],
    "form-action": [CSP.SELF],
    "frame-ancestors": [CSP.NONE],
    "base-uri": [CSP.NONE],
    "object-src": [CSP.NONE],
}

PERMISSIONS_POLICY = (
    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), "
    "microphone=(), payment=(), usb=()"
)

# Health probes must answer over plain HTTP inside the platform network.
SECURE_REDIRECT_EXEMPT = [r"^health/"]

# ----------------------------------------------------------------- request limits
DATA_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024  # 2 MiB non-file request body
DATA_UPLOAD_MAX_NUMBER_FIELDS = 500
DATA_UPLOAD_MAX_NUMBER_FILES = 10
FILE_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024
FILE_UPLOAD_PERMISSIONS = 0o640
FILE_UPLOAD_DIRECTORY_PERMISSIONS = 0o750

# ------------------------------------------------------------ i18n & localisation
LANGUAGE_CODE = "en-gb"
TIME_ZONE = "Africa/Lagos"
USE_I18N = True
USE_TZ = True

# --------------------------------------------------------------------- static/media
STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
# Private uploads will NOT live under a web-served path; see docs/ARCHITECTURE.md.
MEDIA_ROOT = BASE_DIR / "var" / "media"
MEDIA_URL = "/media-not-public/"

STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage"},
}

# -------------------------------------------------------------------------- admin
# The admin path is configurable so it is not trivially discoverable. This is
# defence in depth only; the real controls are authentication and MFA (Phase 2).
ADMIN_URL_PATH = (env_str("DJANGO_ADMIN_URL_PATH") or "admin/").strip("/") + "/"

# ----------------------------------------------------------------------------- AI
# No live provider is integrated in Phase 1. "disabled" makes every AI call fail
# closed. See apps/ai and docs/ARCHITECTURE.md §AI.
AI_PROVIDER = env_str("AI_PROVIDER") or "disabled"
AI_MAX_OUTPUT_TOKENS = env_int("AI_MAX_OUTPUT_TOKENS", 1024)

# --------------------------------------------------------------------- site meta
SITE_NAME = "ImpactX"

# ------------------------------------------------------------------------ logging
LOG_LEVEL = env_str("DJANGO_LOG_LEVEL") or "INFO"
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {
        "request_id": {"()": "apps.core.logging.RequestIDFilter"},
        "redact": {"()": "apps.core.logging.RedactSecretsFilter"},
    },
    "formatters": {
        "json": {"()": "apps.core.logging.JSONFormatter"},
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "json",
            "filters": ["request_id", "redact"],
        },
    },
    "root": {"handlers": ["console"], "level": LOG_LEVEL},
    "loggers": {
        "django": {"handlers": ["console"], "level": LOG_LEVEL, "propagate": False},
        "django.security": {"handlers": ["console"], "level": "INFO", "propagate": False},
        # Never log SQL with parameters outside explicit local debugging.
        "django.db.backends": {"handlers": ["console"], "level": "WARNING", "propagate": False},
        "impactx": {"handlers": ["console"], "level": LOG_LEVEL, "propagate": False},
    },
}
