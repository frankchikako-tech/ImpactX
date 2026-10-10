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
