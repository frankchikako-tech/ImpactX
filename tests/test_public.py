import re

import pytest

from apps.public.content import JOURNEY_STAGES, TRACKS


@pytest.fixture
def html(client) -> str:
    response = client.get("/")
    assert response.status_code == 200
    return str(response.content.decode())


def test_home_presents_all_six_stages_in_order(html):
    names = [s.name for s in JOURNEY_STAGES]
    assert names == ["Open", "Validate", "Build", "Launch", "Fund", "Grow"]
    positions = [html.index(f'id="stage-{s.slug}"') for s in JOURNEY_STAGES]
    assert positions == sorted(positions)


def test_home_presents_three_tracks(html):
    for track in TRACKS:
        assert track.name in html
    assert {t.slug for t in TRACKS} == {"venture", "business", "social"}


def test_funding_is_never_presented_as_guaranteed(html):
    text = re.sub(r"\s+", " ", html).lower()
    assert "funding is never guaranteed" in text
    for forbidden in (
        "guaranteed funding",
        "funding guaranteed",
        "guaranteed investment",
        "get funded",
        "testimonial",
    ):
        assert forbidden not in text


def test_home_has_no_inline_scripts_or_styles(html):
    # The strict CSP blocks un-nonced inline code; keep templates compatible.
    assert "<script" not in html
    assert "<style" not in html
    assert " style=" not in html
    assert not re.search(r"\son[a-z]+=", html)


def test_home_collects_no_personal_data(html):
    assert "<form" not in html
    assert "<input" not in html


def test_illustrative_preview_is_labelled(html):
    assert "Illustration only, not a real venture" in html


def test_non_production_pages_are_noindex(html):
    assert '<meta name="robots" content="noindex, nofollow">' in html


def test_custom_404_is_safe(client):
    response = client.get("/does-not-exist/")
    assert response.status_code == 404
    body = response.content.decode()
    assert "We can&#x27;t find that page" in body or "We can't find that page" in body
    assert "Traceback" not in body
    assert "Reference:" in body


def test_public_pages_reject_writes(client):
    assert client.post("/").status_code == 405
