"""Public marketing pages. No personal data is collected here in Phase 1."""

from django.http import HttpRequest, HttpResponse
from django.shortcuts import render
from django.views.decorators.http import require_safe

from .content import JOURNEY_STAGES, PRINCIPLES, TRACKS


@require_safe
def home(request: HttpRequest) -> HttpResponse:
    return render(
        request,
        "public/home.html",
        {"stages": JOURNEY_STAGES, "tracks": TRACKS, "principles": PRINCIPLES},
    )
