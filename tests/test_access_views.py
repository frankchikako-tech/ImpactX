"""HTTP-level authorisation: every protected route, every role, identifier
tampering, mass assignment and administrative controls."""

from __future__ import annotations

import uuid
from unittest import mock

import pytest
from allauth.account.models import EmailAddress
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client

from apps.access.models import RoleAssignment
from apps.access.roles import Role
from apps.accounts.models import User
from apps.audit.models import AuditEvent, EventType

from .conftest import PASSWORD, is_logged_in, login

pytestmark = pytest.mark.django_db


@pytest.fixture
def people(make_user):
    return {
        "admin": make_user("admin@example.test", roles=(Role.ADMINISTRATOR,)),
        "admin2": make_user("admin2@example.test", roles=(Role.ADMINISTRATOR,)),
        "staff": make_user("staff@example.test", roles=(Role.STAFF,)),
        "reviewer": make_user("reviewer@example.test", roles=(Role.REVIEWER,)),
        "founder": make_user("founder@example.test", roles=(Role.FOUNDER,)),
        "victim": make_user("victim@example.test", roles=(Role.FOUNDER,)),
    }


def as_user(user: User) -> Client:
    client = Client()
    response = login(client, user.email)
    assert response.status_code == 302, "test login failed"
    assert is_logged_in(client), "test login failed"
    return client


def staff_urls(target: User) -> dict[str, tuple[str, str]]:
    pid = target.public_id
    return {
        "users": ("get", "/staff/users/"),
        "detail": ("get", f"/staff/users/{pid}/"),
        "grant": ("post", f"/staff/users/{pid}/roles/grant/"),
        "revoke": ("post", f"/staff/users/{pid}/roles/revoke/"),
        "suspend": ("post", f"/staff/users/{pid}/suspend/"),
        "reactivate": ("post", f"/staff/users/{pid}/reactivate/"),
        "audit": ("get", "/staff/audit/"),
    }


# ------------------------------------------------------------ deny by default


def test_anonymous_users_are_sent_to_login_everywhere(people):
    client = Client()
    for method, url in [
        *staff_urls(people["victim"]).values(),
        ("get", "/account/"),
        ("get", "/account/profile/"),
    ]:
        response = getattr(client, method)(url, {"role": "mentor"})
        assert response.status_code == 302, url
        assert response["Location"].startswith("/account/login/"), url


@pytest.mark.parametrize("who", ["founder", "reviewer"])
def test_non_staff_roles_get_403_on_every_staff_route(people, who):
    client = as_user(people[who])
    for name, (method, url) in staff_urls(people["victim"]).items():
        response = getattr(client, method)(url, {"role": "administrator"})
        assert response.status_code == 403, name
    assert AuditEvent.objects.filter(event_type=EventType.ACCESS_DENIED).count() >= 7
    assert not RoleAssignment.objects.filter(
        role=Role.ADMINISTRATOR, user=people["victim"]
    ).exists()


def test_staff_can_view_people_but_not_change_privileges_or_read_audit(people):
    client = as_user(people["staff"])
    urls = staff_urls(people["victim"])
    assert client.get(urls["users"][1]).status_code == 200
    detail = client.get(urls["detail"][1])
    assert detail.status_code == 200
    assert b"Grant role" not in detail.content
    assert b"Suspend account" not in detail.content
    for name in ("grant", "revoke", "suspend", "reactivate", "audit"):
        method, url = urls[name]
        assert getattr(client, method)(url, {"role": "mentor"}).status_code == 403, name
    people["victim"].refresh_from_db()
    assert people["victim"].is_active


def test_unknown_identifiers_return_404_not_500(people):
    client = as_user(people["admin"])
    assert client.get(f"/staff/users/{uuid.uuid4()}/").status_code == 404
    assert client.get("/staff/users/1/").status_code == 404, "integer IDs are never routable"
    assert client.get("/staff/users/not-a-uuid/").status_code == 404


# --------------------------------------------------------- privileged actions


def test_admin_without_session_mfa_is_stopped_before_any_change(people):
    client = Client()
    client.force_login(people["admin"])  # session without a second factor
    response = client.post(
        f"/staff/users/{people['victim'].public_id}/roles/grant/", {"role": "mentor"}
    )
    assert response.status_code == 302
    assert response["Location"] == "/account/security/"
    assert not RoleAssignment.objects.filter(user=people["victim"], role=Role.MENTOR).exists()
    assert AuditEvent.objects.filter(event_type=EventType.PRIVILEGE_WITHHELD).exists()


def test_admin_can_grant_and_revoke_roles_through_console(people):
    client = as_user(people["admin"])  # real login counts as recent authentication
    url = f"/staff/users/{people['victim'].public_id}/roles/"
    assert client.post(url + "grant/", {"role": "mentor"}).status_code == 302
    assert RoleAssignment.objects.active().filter(user=people["victim"], role="mentor").exists()
    assert client.post(url + "revoke/", {"role": "mentor"}).status_code == 302
    assert not RoleAssignment.objects.active().filter(user=people["victim"], role="mentor").exists()


def test_admin_cannot_change_own_roles_via_tampered_identifier(people):
    client = as_user(people["admin"])
    own = f"/staff/users/{people['admin'].public_id}/"
    assert client.post(own + "roles/revoke/", {"role": "administrator"}).status_code == 404
    assert client.post(own + "suspend/").status_code == 404
    assert (
        RoleAssignment.objects.active().filter(user=people["admin"], role="administrator").exists()
    )
    assert AuditEvent.objects.filter(event_type=EventType.ACCESS_DENIED).exists()


def test_invalid_role_value_is_rejected(people):
    client = as_user(people["admin"])
    client.post(f"/staff/users/{people['victim'].public_id}/roles/grant/", {"role": "god"})
    assert not RoleAssignment.objects.filter(user=people["victim"], role="god").exists()


def test_admin_suspension_ends_target_sessions(people):
    victim_client = as_user(people["victim"])
    admin_client = as_user(people["admin"])
    admin_client.post(f"/staff/users/{people['victim'].public_id}/suspend/", {"reason": "test"})
    people["victim"].refresh_from_db()
    assert not people["victim"].is_active
    assert victim_client.get("/account/").status_code == 302


def test_audit_log_lists_every_event_including_the_oldest(people):
    from apps.audit.models import Outcome
    from apps.audit.services import record

    record(EventType.LOGIN_FAILED, Outcome.FAILURE)
    client = as_user(people["admin"])
    total_before = AuditEvent.objects.count()
    response = client.get("/staff/audit/")
    rows = response.content.count(b"<tr>") - 1  # minus the header row
    assert rows == total_before + 1, "the view's own event must not displace older rows"
    assert b"Login failed" in response.content


def test_audit_log_view_is_admin_only_and_itself_audited(people):
    assert as_user(people["staff"]).get("/staff/audit/").status_code == 403
    response = as_user(people["admin"]).get("/staff/audit/")
    assert response.status_code == 200
    assert AuditEvent.objects.filter(event_type=EventType.AUDIT_VIEWED).exists()


# ------------------------------------------------------------- self-service


def test_profile_ignores_privileged_and_identity_fields(people):
    founder = people["founder"]
    original = (founder.email, founder.public_id)
    client = as_user(founder)
    response = client.post(
        "/account/profile/",
        {
            "full_name": "Ada Synthetic",
            "preferred_name": "Ada",
            "email": "attacker@example.test",
            "public_id": str(uuid.uuid4()),
            "is_staff": "on",
            "is_superuser": "on",
            "is_active": "off",
            "role": "administrator",
            "user": people["victim"].pk,
        },
    )
    assert response.status_code == 302
    founder.refresh_from_db()
    assert founder.full_name == "Ada Synthetic"
    assert (founder.email, founder.public_id) == original
    assert not founder.is_staff
    assert not founder.is_superuser
    assert founder.is_active
    assert not RoleAssignment.objects.filter(user=founder, role=Role.ADMINISTRATOR).exists()
    people["victim"].refresh_from_db()
    assert people["victim"].full_name == ""


def test_user_cannot_remove_or_take_over_another_users_email(people):
    client = as_user(people["founder"])
    client.post("/account/email/", {"action_remove": "", "email": "victim@example.test"})
    client.post("/account/email/", {"action_primary": "", "email": "victim@example.test"})
    victim_address = EmailAddress.objects.get(email="victim@example.test")
    assert victim_address.user_id == people["victim"].pk
    assert victim_address.primary
    assert victim_address.verified


def test_dashboard_shows_roles_as_read_only(people):
    response = as_user(people["reviewer"]).get("/account/")
    assert response.status_code == 200
    assert b"Reviewer" in response.content
    assert b"You can't change them yourself" in response.content
    assert b"Open staff console" not in response.content


# ------------------------------------------------------------- admin site


def test_admin_site_requires_administrator_role(people, settings):
    admin_url = "/" + settings.ADMIN_URL_PATH
    anonymous = Client().get(admin_url, follow=True)
    final_url = anonymous.redirect_chain[-1][0]
    assert final_url.startswith("/account/login/"), "admin sign-in must go through allauth"

    for who in ("founder", "staff"):
        assert as_user(people[who]).get(admin_url).status_code == 302  # bounced, no access
    assert as_user(people["admin"]).get(admin_url).status_code == 200


def test_superuser_flag_alone_does_not_open_admin(make_user, settings):
    user = make_user("legacy@example.test")
    User.objects.filter(pk=user.pk).update(is_staff=True, is_superuser=True)
    response = as_user(user).get("/" + settings.ADMIN_URL_PATH)
    assert response.status_code == 302


def test_admin_cannot_edit_privilege_fields_or_delete_users(people, settings):
    client = as_user(people["admin"])
    base = f"/{settings.ADMIN_URL_PATH}accounts/user/{people['victim'].pk}/"
    client.post(
        base + "change/",
        {"full_name": "Renamed", "preferred_name": "", "is_staff": "on", "is_active": ""},
    )
    people["victim"].refresh_from_db()
    assert not people["victim"].is_staff
    assert people["victim"].is_active
    assert client.post(base + "delete/", {"post": "yes"}).status_code == 403
    assert User.objects.filter(pk=people["victim"].pk).exists()
    add = f"/{settings.ADMIN_URL_PATH}access/roleassignment/add/"
    assert client.get(add).status_code == 403


# ---------------------------------------------------------- management commands


def test_createsuperuser_is_disabled():
    with pytest.raises(CommandError, match="disabled"):
        call_command("createsuperuser", "--noinput", "--email", "x@example.test")


def test_bootstrap_administrator_creates_verified_admin(db):
    with mock.patch("getpass.getpass", side_effect=[PASSWORD, PASSWORD]):
        call_command("bootstrap_administrator", "--email", "First.Admin@Example.test")
    user = User.objects.get(email="first.admin@example.test")
    assert user.is_staff
    assert not user.is_superuser
    assert EmailAddress.objects.get(user=user).verified
    assert RoleAssignment.objects.active().filter(user=user, role=Role.ADMINISTRATOR).exists()
    assert AuditEvent.objects.filter(
        event_type=EventType.ROLE_GRANTED, target_public_id=user.public_id
    ).exists()


def test_bootstrap_administrator_rejects_weak_password(db):
    with (
        mock.patch("getpass.getpass", side_effect=["password123", "password123"]),
        pytest.raises(CommandError),
    ):
        call_command("bootstrap_administrator", "--email", "weak@example.test")
    assert not User.objects.filter(email="weak@example.test").exists()
