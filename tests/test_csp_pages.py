"""Every page we render must work under the strict CSP: no inline styles,
no inline event handlers, no inline executable scripts. This guards our own
templates and allauth's, which we partly inherit."""

from __future__ import annotations

import re

import pytest
from django.test import Client, override_settings

from apps.access.roles import Role

from .conftest import login

pytestmark = pytest.mark.django_db

INLINE_STYLE = re.compile(r"\sstyle\s*=", re.I)
INLINE_HANDLER = re.compile(r"\son[a-z]+\s*=", re.I)
SCRIPT_TAG = re.compile(r"<script\b([^>]*)>", re.I)


def assert_csp_compatible(html: str, url: str) -> None:
    assert not INLINE_STYLE.search(html), f"inline style attribute on {url}"
    assert not INLINE_HANDLER.search(html), f"inline event handler on {url}"
    for attrs in SCRIPT_TAG.findall(html):
        executable = "src=" in attrs or 'type="application/json"' in attrs
        assert executable, f"inline executable <script> on {url}"
    assert "<style" not in html.lower(), f"inline <style> block on {url}"


ANONYMOUS_PAGES = [
    "/",
    "/account/login/",
    "/account/signup/",
    "/account/password/reset/",
    "/account/password/reset/done/",
    "/account/confirm-email/",
    "/does-not-exist/",
]


@pytest.mark.parametrize("url", ANONYMOUS_PAGES)
def test_anonymous_pages_are_csp_compatible(client, url):
    response = client.get(url)
    assert response.status_code in {200, 404}, url
    assert_csp_compatible(response.content.decode(), url)


@override_settings(SIGNUP_ENABLED=True)
def test_open_signup_page_is_csp_compatible(client):
    response = client.get("/account/signup/")
    assert b'name="password1"' in response.content
    assert_csp_compatible(response.content.decode(), "/account/signup/")


def test_signed_in_and_staff_pages_are_csp_compatible(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    target = make_user("target@example.test", roles=(Role.FOUNDER,))
    client = Client()
    login(client, admin.email)
    # Put the email page into its "pending change" state, which renders extra markup.
    client.post("/account/email/", {"action_add": "", "email": "admin.new@example.test"})
    for url in [
        "/account/",
        "/account/profile/",
        "/account/email/",
        "/account/password/change/",
        "/account/logout/",
        "/account/reauthenticate/",
        "/staff/users/",
        f"/staff/users/{target.public_id}/",
        "/staff/audit/",
    ]:
        response = client.get(url)
        assert response.status_code == 200, url
        assert_csp_compatible(response.content.decode(), url)


def test_phase_2b_pages_are_csp_compatible(make_user):
    from .conftest import login_password_only

    founder = make_user("founder@example.test")
    client = Client()
    login(client, founder.email)
    for url in (
        "/account/security/",
        "/account/sessions/",
        "/account/2fa/totp/activate/",
    ):
        response = client.get(url)
        assert response.status_code == 200, url
        assert_csp_compatible(response.content.decode(), url)

    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    staged = Client()
    login_password_only(staged, admin.email)
    page = staged.get("/account/2fa/authenticate/")
    assert page.status_code == 200
    assert_csp_compatible(page.content.decode(), "/account/2fa/authenticate/")

    admin_client = Client()
    login(admin_client, admin.email)
    for url in (
        "/account/security/recovery-codes/",
        "/account/2fa/totp/deactivate/",
        "/account/2fa/reauthenticate/",  # MFA users only; others go to password reauth
    ):
        response = admin_client.get(url)
        assert response.status_code == 200, url
        assert_csp_compatible(response.content.decode(), url)
