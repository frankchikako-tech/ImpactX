"""Password validators specific to ImpactX (ASVS 5.0.0 V6.1.2, V6.2.11)."""

from __future__ import annotations

from typing import Any

from django.core.exceptions import ValidationError

# Documented context-specific words (see docs/SECURITY.md §4). Passwords containing
# any of them are easy to guess for anyone who knows the platform.
CONTEXT_WORDS: tuple[str, ...] = (
    "impactx",
    "impact-x",
    "impact_x",
    "byupathway",
    "byu-pathway",
    "pathway",
    "brigham",
)


class ContextWordsValidator:
    def validate(self, password: str, user: Any = None) -> None:
        lowered = password.lower()
        if any(word in lowered for word in CONTEXT_WORDS):
            raise ValidationError(
                "Please avoid words closely associated with ImpactX or its partners.",
                code="password_context_word",
            )

    def get_help_text(self) -> str:
        return "Your password can't contain words closely associated with ImpactX."
