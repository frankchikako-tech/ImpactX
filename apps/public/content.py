"""Public-site copy kept as structured data so it is reviewable in one place.

Content rules (CLAUDE.md): no fabricated statistics, testimonials, partners or
funding promises. Funding is always described as subject to review and
availability.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Stage:
    number: int
    slug: str
    name: str
    question: str
    summary: str
    activities: tuple[str, ...]
    evidence: str
    gate: str


@dataclass(frozen=True, slots=True)
class Track:
    slug: str
    name: str
    tagline: str
    description: str
    for_whom: str
    success: str


@dataclass(frozen=True, slots=True)
class Principle:
    title: str
    body: str


JOURNEY_STAGES: tuple[Stage, ...] = (
    Stage(
        1,
        "open",
        "Open",
        "Is there a problem worth your time?",
        "Join ImpactX, set up your founder profile and choose the problem you want to work on.",
        ("Founder profile and goals", "Problem statement", "Track selection"),
        "A clear problem statement and the people who experience it.",
        "Onboarding complete",
    ),
    Stage(
        2,
        "validate",
        "Validate",
        "Do real customers have this problem?",
        "Talk to customers, study competitors and run small experiments before building.",
        ("Customer interviews", "Competitor analysis", "Validation experiments"),
        "Interview notes, experiment results and what you learned.",
        "Evidence reviewed by a person",
    ),
    Stage(
        3,
        "build",
        "Build",
        "What is the smallest thing that proves value?",
        "Design your business model and build a minimum viable product with clear milestones.",
        ("Business model", "MVP plan", "Milestones"),
        "A working MVP and the results of early use.",
        "Milestones verified",
    ),
    Stage(
        4,
        "launch",
        "Launch",
        "Will people use it, pay for it or benefit from it?",
        "Put your product in front of real customers and measure what happens.",
        ("Go-to-market plan", "First customers", "Traction metrics"),
        "Sales, usage or impact data you can stand behind.",
        "Traction reviewed",
    ),
    Stage(
        5,
        "fund",
        "Fund",
        "What would capital let you do that you cannot do now?",
        "Eligible ventures may apply for intensive support or funding. Every decision is "
        "made by people, and funding depends on review and availability.",
        ("Application", "Due diligence", "Human review panel"),
        "A complete application backed by your evidence history.",
        "Decision by a review panel",
    ),
    Stage(
        6,
        "grow",
        "Grow",
        "How do you sustain and scale what works?",
        "Keep building with mentors, specialists and a long-term record of your progress.",
        ("Mentor support", "Growth milestones", "Alumni network"),
        "Ongoing progress updates and outcomes.",
        "Continuing support",
    ),
)

TRACKS: tuple[Track, ...] = (
    Track(
        "venture",
        "ImpactX Venture",
        "For startups built to scale",
        "High-growth ventures pursuing large markets through technology or a repeatable model.",
        "Founders who want to build quickly and may raise investment later.",
        "Rapid, repeatable growth in customers and revenue.",
    ),
    Track(
        "business",
        "ImpactX Business",
        "For sustainable, profitable businesses",
        "Small and medium enterprises built for steady profit, local employment and resilience.",
        "Founders building a trading, service or production business.",
        "Healthy margins, reliable cash flow and lasting customers.",
    ),
    Track(
        "social",
        "ImpactX Social",
        "For ventures that measure good",
        "Ventures whose main purpose is measurable social or environmental impact.",
        "Founders tackling problems in education, health, livelihoods and more.",
        "Outcomes for people that are measured, verified and reported honestly.",
    ),
)

PRINCIPLES: tuple[Principle, ...] = (
    Principle(
        "Evidence over pitches",
        "Progress is based on what you have done and can show, not on how well you present.",
    ),
    Principle(
        "Private by default",
        "Your evidence and reports are private. A public Founder Journal is published only "
        "if you choose to share it.",
    ),
    Principle(
        "People make the decisions",
        "Progression, verification and funding decisions are made by people. AI tools coach "
        "and suggest; they never decide.",
    ),
    Principle(
        "Honest about funding",
        "Funding is never guaranteed. It depends on eligibility, review and the capital "
        "available at the time.",
    ),
)
