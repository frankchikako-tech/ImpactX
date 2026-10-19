"""ImpactX-specific system checks, run by `manage.py check` (and `--deploy`)."""

from __future__ import annotations

from typing import Any

from django.conf import settings
from django.core.checks import CheckMessage, Error, Tags, Warning, register


@register(Tags.security, deploy=True)
def impactx_deploy_checks(app_configs: Any, **kwargs: Any) -> list[CheckMessage]:
    messages: list[CheckMessage] = []
    if settings.DEBUG:
        messages.append(Error("DEBUG must be False when deploying.", id="impactx.E001"))
    if not settings.SECURE_CSP:
        messages.append(Error("SECURE_CSP must be configured.", id="impactx.E002"))
    if settings.PASSWORD_HASHERS[0] != "django.contrib.auth.hashers.Argon2PasswordHasher":
        messages.append(Error("Argon2 must be the primary password hasher.", id="impactx.E003"))
    if settings.AI_PROVIDER != "disabled":
        messages.append(
            Warning(
                "An AI provider is enabled. Confirm data-processing review is recorded "
                "in docs/DECISIONS.md before sending founder data.",
                id="impactx.W001",
            )
        )
    return messages


@register(Tags.security, deploy=True)
def impactx_proxy_checks(app_configs: Any, **kwargs: Any) -> list[CheckMessage]:
    """Flag inconsistent reverse-proxy settings (ADR-024).

    The correct ALLAUTH_TRUSTED_PROXY_COUNT depends on the hosting platform (D13)
    and is never guessed here; these checks only catch contradictions.
    """
    messages: list[CheckMessage] = []
    proxy_count = int(getattr(settings, "ALLAUTH_TRUSTED_PROXY_COUNT", 0))
    trusts_proxy_https = getattr(settings, "SECURE_PROXY_SSL_HEADER", None) is not None
    client_ip_header = getattr(settings, "ALLAUTH_TRUSTED_CLIENT_IP_HEADER", None)

    if trusts_proxy_https and proxy_count == 0 and not client_ip_header:
        messages.append(
            Warning(
                "A TLS-terminating proxy is trusted (DJANGO_TRUST_PROXY_SSL_HEADER) but "
                "ALLAUTH_TRUSTED_PROXY_COUNT is 0, so every client will appear to come "
                "from the proxy's IP: per-IP rate limits become global and audit IPs "
                "are meaningless.",
                hint="Set ALLAUTH_TRUSTED_PROXY_COUNT to the number of proxies your "
                "platform documents (decision D13).",
                id="impactx.W002",
            )
        )
    if proxy_count > 0 and not trusts_proxy_https:
        messages.append(
            Warning(
                "ALLAUTH_TRUSTED_PROXY_COUNT > 0 implies a reverse proxy, but "
                "DJANGO_TRUST_PROXY_SSL_HEADER is off: HTTPS detection and the SSL "
                "redirect will not see the original scheme.",
                hint="Confirm the proxy topology and set both settings consistently.",
                id="impactx.W003",
            )
        )
    if client_ip_header:
        messages.append(
            Warning(
                "ALLAUTH_TRUSTED_CLIENT_IP_HEADER is set: that header is trusted "
                "verbatim. It is safe only if the platform always overwrites it.",
                id="impactx.W004",
            )
        )
    return messages
