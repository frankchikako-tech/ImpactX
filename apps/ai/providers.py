"""Model provider abstraction.

Application code never imports a vendor SDK directly; it goes through the
gateway, which talks to a `ModelProvider`. Adding a real provider means one
new class here plus a recorded data-processing review in docs/DECISIONS.md.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from django.conf import settings

from .types import AIUnavailableError, Message, ProviderResult


class ModelProvider(Protocol):
    name: str

    def complete(self, messages: Sequence[Message], *, max_output_tokens: int) -> ProviderResult:
        """Return a completion. Must raise AIUnavailableError on any provider failure."""
        ...


class DisabledProvider:
    """Default. Every call fails closed so no data leaves the platform."""

    name = "disabled"

    def complete(self, messages: Sequence[Message], *, max_output_tokens: int) -> ProviderResult:
        raise AIUnavailableError("AI features are not enabled in this environment.")


class EchoTestProvider:
    """Deterministic offline provider for automated tests only."""

    name = "echo-test"

    def __init__(self) -> None:
        self.calls: list[list[Message]] = []

    def complete(self, messages: Sequence[Message], *, max_output_tokens: int) -> ProviderResult:
        self.calls.append(list(messages))
        last = messages[-1].content if messages else ""
        text = f"[echo] {last[:200]}"
        return ProviderResult(
            text=text,
            input_tokens=sum(len(m.content) // 4 for m in messages),
            output_tokens=len(text) // 4,
            model=self.name,
        )


def get_provider() -> ModelProvider:
    configured = settings.AI_PROVIDER
    if configured == "disabled":
        return DisabledProvider()
    if configured == "echo-test" and settings.ENVIRONMENT in {"development", "test"}:
        return EchoTestProvider()
    raise AIUnavailableError(f"Unknown or disallowed AI provider: {configured!r}")
