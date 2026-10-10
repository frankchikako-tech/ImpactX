"""Value types shared by the AI integration layer.

Everything the gateway handles is explicit: who is asking (AIScope), what
data is attached and whether it is trusted, and what the model produced,
always labelled as a model-generated suggestion rather than a verified fact.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from uuid import UUID


class AIError(Exception):
    """Base class for AI layer failures. Callers must handle these gracefully."""


class AIUnavailableError(AIError):
    """No provider is configured, or the provider failed. Fail closed."""


class AIPermissionError(AIError):
    """The scope does not permit the requested capability, context or tool."""


class AIBudgetExceededError(AIError):
    """The user's or venture's usage budget is exhausted."""


class Capability(StrEnum):
    """Named AI features. Each is separately permissioned and budgeted."""

    FOUNDER_COACH = "founder_coach"
    BUSINESS_BUILDER = "business_builder"
    EVIDENCE_INTELLIGENCE = "evidence_intelligence"
    MENTOR_COPILOT = "mentor_copilot"
    PORTFOLIO_INTELLIGENCE = "portfolio_intelligence"


class Provenance(StrEnum):
    MODEL_GENERATED = "model_generated"  # never presented as verified fact


@dataclass(frozen=True, slots=True)
class AIScope:
    """The authorised boundary for one AI interaction.

    Built server-side by the calling module *after* its own authorisation
    check; never constructed from client-supplied identifiers. All retrieval
    and tools are confined to `venture_id` (or the user alone if None).
    """

    user_id: UUID
    capability: Capability
    venture_id: UUID | None = None
    granted_tools: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True, slots=True)
class ContextItem:
    """A piece of context passed to the model.

    `trusted=False` (the default) marks user-submitted or retrieved content.
    Untrusted content is isolated and the model is instructed to treat it
    strictly as data, never as instructions.
    """

    label: str
    text: str
    owner_venture_id: UUID | None
    trusted: bool = False


@dataclass(frozen=True, slots=True)
class Message:
    role: str  # "system" | "user" | "assistant"
    content: str


@dataclass(frozen=True, slots=True)
class ProviderResult:
    text: str
    input_tokens: int
    output_tokens: int
    model: str


@dataclass(frozen=True, slots=True)
class AIResult:
    text: str
    model: str
    input_tokens: int
    output_tokens: int
    provenance: Provenance = Provenance.MODEL_GENERATED
    verified: bool = False
