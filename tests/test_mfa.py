"""Privileged-account MFA: enforcement, bypass attempts, enrolment, recovery
codes, replay, rate limits, step-up, resets and audit hygiene."""

from __future__ import annotations

import json
import re
import time
from unittest import mock

import pytest
from allauth.mfa.models import Authenticator
from django.core import mail
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client

from apps.access.models import RoleAssignment
from apps.access.policy import has_perm, permissions_of
from apps.access.roles import Perm, Role
from apps.accounts import mfa
from apps.accounts.models import RecoveryCode, User
from apps.audit.models import AuditEvent, EventType

from .conftest import (
    PASSWORD,
    TOTP_SECRET,
    add_totp,
    fresh_totp_code,
    is_logged_in,
    last_email_link,
    login,
    login_password_only,
    totp_code,
)

pytestmark = pytest.mark.django_db

STAFF_URL = "/staff/users/"
CODE_RE = re.compile(r"[0-9A-Z]{4}(?:-[0-9A-Z]{4}){5}")


def _events(kind: EventType) -> int:
    return AuditEvent.objects.filter(event_type=kind).count()


def _age_mfa_records(client: Client, seconds: int) -> None:
    session = client.session
    records = session.get("account_authentication_methods", [])
    for rec in records:
        rec["at"] = float(rec["at"]) - seconds
    session["account_authentication_methods"] = records
    session.save()


# ----------------------------------------------------- server-side enforcement


def test_privileged_user_without_authenticator_gets_no_privileges(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,), mfa=False)
    assert not has_perm(admin, Perm.ROLES_ASSIGN)
    assert permissions_of(admin) == {Perm.ACCOUNT_SELF_SERVICE}

    client = Client()
    login(client, admin.email)  # no authenticator -> allauth asks for no second factor
    assert is_logged_in(client)
    response = client.get(STAFF_URL)
    assert response.status_code == 302
    assert response["Location"] == "/account/security/"
    assert _events(EventType.PRIVILEGE_WITHHELD) == 1


def test_privileged_role_permissions_need_mfa_in_this_session(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,), session_mfa=False)
    assert not has_perm(admin, Perm.ROLES_ASSIGN), "authenticator alone is not enough"
    client = Client()
    client.force_login(admin)  # session without an MFA record (e.g. reused cookie)
    assert client.get(STAFF_URL).status_code == 302


def test_password_alone_does_not_complete_privileged_sign_in(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    client = Client()
    response = login_password_only(client, admin.email)
    assert response["Location"].startswith("/account/2fa/authenticate")
    assert not is_logged_in(client), "no session until the second factor succeeds"
    assert client.get(STAFF_URL).status_code == 302  # anonymous -> login


def test_full_mfa_sign_in_unlocks_staff_tools(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    client = Client()
    login(client, admin.email)
    assert is_logged_in(client)
    assert client.get(STAFF_URL).status_code == 200
    assert _events(EventType.MFA_SUCCEEDED) == 1


@pytest.mark.parametrize(
    "url",
    ["/staff/users/", "/staff/audit/", "/admin/", "/admin/accounts/user/"],
)
def test_no_alternate_route_bypasses_mfa(make_user, url):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,), session_mfa=False)
    client = Client()
    client.force_login(admin)
    response = client.get(url)
    assert response.status_code in {302, 403}, url


def test_privileged_post_without_mfa_changes_nothing(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,), mfa=False)
    victim = make_user("victim@example.test")
    client = Client()
    login(client, admin.email)
    client.post(f"/staff/users/{victim.public_id}/roles/grant/", {"role": "staff"})
    client.post(f"/staff/users/{victim.public_id}/suspend/")
    victim.refresh_from_db()
    assert victim.is_active
    assert not RoleAssignment.objects.filter(user=victim, role=Role.STAFF).exists()


def test_suspended_privileged_user_cannot_sign_in_even_with_totp(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,), is_active=False)
    client = Client()
    login(client, admin.email)
    assert not is_logged_in(client)


def test_password_reset_does_not_bypass_mfa(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    client = Client()
    client.post("/account/password/reset/", {"email": admin.email})
    link = last_email_link(r"/account/password/reset/key/[^\s]+/")
    form_url = client.get(link, follow=True).redirect_chain[-1][0]
    new = "brand-new-Synthetic-pw1"
    client.post(form_url, {"password1": new, "password2": new})
    assert not is_logged_in(client), "reset never signs the user in"
    response = login_password_only(Client(), admin.email, new)
    assert response["Location"].startswith("/account/2fa/authenticate")


# ---------------------------------------------------------- codes and limits


def test_wrong_totp_code_is_rejected_and_audited(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    client = Client()
    login_password_only(client, admin.email)
    client.post("/account/2fa/authenticate/", {"code": "000000"})
    assert not is_logged_in(client)
    assert _events(EventType.MFA_FAILED) == 1


def test_totp_code_cannot_be_replayed(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    code = fresh_totp_code(admin)
    first, second = Client(), Client()
    login_password_only(first, admin.email)
    first.post("/account/2fa/authenticate/", {"code": code})
    login_password_only(second, admin.email)
    second.post("/account/2fa/authenticate/", {"code": code})  # same code, same step
    assert is_logged_in(first)
    assert not is_logged_in(second)


def test_mfa_attempts_are_rate_limited(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    client = Client()
    login_password_only(client, admin.email)
    for _ in range(8):
        client.post("/account/2fa/authenticate/", {"code": "000000"})
    response = client.post("/account/2fa/authenticate/", {"code": fresh_totp_code(admin)})
    assert not is_logged_in(client), "correct code refused once the limit is hit"
    assert b"Too many" in response.content


def test_mfa_form_requires_csrf(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    strict = Client(enforce_csrf_checks=True)
    page = strict.get("/account/login/")
    token = page.cookies["csrftoken"].value
    strict.post(
        "/account/login/",
        {"login": admin.email, "password": PASSWORD, "csrfmiddlewaretoken": token},
    )
    response = strict.post("/account/2fa/authenticate/", {"code": fresh_totp_code(admin)})
    assert response.status_code == 403
    assert not is_logged_in(strict)


# ------------------------------------------------------------ recovery codes


def _generate_codes(client: Client) -> list[str]:
    response = client.post("/account/security/recovery-codes/")
    assert response.status_code == 200, response.get("Location")
    assert response["Cache-Control"] == "no-store"
    return CODE_RE.findall(response.content.decode())


def test_recovery_codes_shown_once_and_stored_hashed(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    client = Client()
    login(client, admin.email)
    codes = _generate_codes(client)
    assert len(codes) == 10
    assert len(set(codes)) == 10
    stored = json.dumps(list(RecoveryCode.objects.values()), default=str)
    for code in codes:
        assert code not in stored
        assert code.replace("-", "") not in stored
    again = client.get("/account/security/recovery-codes/").content.decode()
    assert not CODE_RE.findall(again), "codes are never displayed again"
    audit = json.dumps(list(AuditEvent.objects.values()), default=str)
    assert not any(code in audit for code in codes)


def test_recovery_code_signs_in_once_only(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    codes = mfa.generate_recovery_codes(admin)
    client = Client()
    login_password_only(client, admin.email)
    client.post("/account/2fa/authenticate/", {"code": codes[0].lower()})  # case-insensitive
    assert is_logged_in(client)
    assert client.get(STAFF_URL).status_code == 200, "recovery code counts as MFA"
    assert _events(EventType.RECOVERY_CODE_USED) == 1
    assert any("recovery code was used" in m.subject.lower() for m in mail.outbox)

    reuse = Client()
    login_password_only(reuse, admin.email)
    reuse.post("/account/2fa/authenticate/", {"code": codes[0]})
    assert not is_logged_in(reuse)
    assert mfa.remaining_recovery_codes(admin) == 9


def test_recovery_code_consumption_is_atomic(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    code = mfa.generate_recovery_codes(admin)[0]
    results = [mfa.consume_recovery_code(admin, code) for _ in range(3)]
    assert results == [True, False, False]


def test_regenerating_codes_invalidates_old_ones(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    old = mfa.generate_recovery_codes(admin)
    mfa.generate_recovery_codes(admin)
    assert not mfa.consume_recovery_code(admin, old[0])


def test_recovery_codes_are_another_users_never(make_user):
    one = make_user("one@example.test", roles=(Role.STAFF,))
    two = make_user("two@example.test", roles=(Role.STAFF,))
    code = mfa.generate_recovery_codes(one)[0]
    assert not mfa.consume_recovery_code(two, code)
    assert mfa.consume_recovery_code(one, code)


def test_generating_codes_requires_fresh_mfa(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    client = Client()
    login(client, admin.email)
    _age_mfa_records(client, 600)
    response = client.post("/account/security/recovery-codes/")
    assert response.status_code == 302
    assert response["Location"].startswith("/account/2fa/reauthenticate/")
    assert not RecoveryCode.objects.filter(user=admin).exists()


# ------------------------------------------------------ enrolment / disabling


def test_founder_can_enrol_and_then_disable_mfa_with_step_up(
    make_user, django_capture_on_commit_callbacks
):
    founder = make_user("founder@example.test", roles=(Role.FOUNDER,))
    client = Client()
    login(client, founder.email)
    page = client.get("/account/2fa/totp/activate/")
    assert page.status_code == 200
    secret = client.session["mfa.totp.secret"]
    # allauth emits authenticator_added on transaction commit, which in production
    # happens inside the request. Under the test transaction it is deferred, so run
    # the captured callbacks inside allauth's request context.
    with django_capture_on_commit_callbacks(execute=False) as callbacks:
        client.post("/account/2fa/totp/activate/", {"code": totp_code(secret)})
    from allauth.core.context import request_context
    from django.test import RequestFactory

    with request_context(RequestFactory().get("/")):
        for callback in callbacks:
            callback()
    assert Authenticator.objects.filter(user=founder, type="totp").exists()
    assert _events(EventType.MFA_ENABLED) == 1

    # No MFA in this session yet: disabling needs a fresh second factor.
    response = client.post("/account/2fa/totp/deactivate/")
    assert response["Location"].startswith("/account/2fa/reauthenticate/")
    assert Authenticator.objects.filter(user=founder).exists()

    from django.core.cache import cache

    cache.delete(f"allauth.mfa.totp.used?user={founder.pk}&code={totp_code(secret)}")
    client.post("/account/2fa/reauthenticate/", {"code": totp_code(secret)})
    client.post("/account/2fa/totp/deactivate/")
    assert not Authenticator.objects.filter(user=founder).exists()
    assert _events(EventType.MFA_DISABLED) == 1


def test_privileged_user_cannot_disable_their_authenticator(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    mfa.generate_recovery_codes(admin)
    client = Client()
    login(client, admin.email)
    client.post("/account/2fa/totp/deactivate/")
    assert Authenticator.objects.filter(user=admin, type="totp").exists()
    assert mfa.remaining_recovery_codes(admin) == 10


def test_email_change_needs_fresh_mfa_for_mfa_users(make_user):
    founder = make_user("founder@example.test", roles=(Role.FOUNDER,), mfa=True)
    client = Client()
    login(client, founder.email)
    _age_mfa_records(client, 600)
    response = client.post("/account/email/", {"action_add": "", "email": "new@example.test"})
    assert response["Location"].startswith("/account/2fa/reauthenticate/")
    assert _events(EventType.STEP_UP_REQUIRED) == 1


# ------------------------------------------------------------- step-up


def test_privileged_actions_need_a_recent_second_factor(make_user):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    victim = make_user("victim@example.test")
    client = Client()
    login(client, admin.email)
    _age_mfa_records(client, 600)  # MFA 10 minutes ago; window is 5
    url = f"/staff/users/{victim.public_id}/roles/grant/"
    response = client.post(url, {"role": "mentor"})
    assert response["Location"].startswith("/account/2fa/reauthenticate/")
    assert not RoleAssignment.objects.filter(user=victim, role="mentor").exists()

    client.post("/account/2fa/reauthenticate/", {"code": fresh_totp_code(admin)})
    client.post(url, {"role": "mentor"})
    assert RoleAssignment.objects.filter(user=victim, role="mentor").exists()


# --------------------------------------------------------------- resets


@pytest.fixture
def team(make_user):
    return {
        "admin": make_user("admin@example.test", roles=(Role.ADMINISTRATOR,)),
        "staff": make_user("staff@example.test", roles=(Role.STAFF,)),
    }


def test_admin_resets_staff_mfa_with_reason(team):
    staff_client = Client()
    login(staff_client, team["staff"].email)
    mfa.generate_recovery_codes(team["staff"])
    admin_client = Client()
    login(admin_client, team["admin"].email)
    admin_client.post(
        f"/staff/users/{team['staff'].public_id}/mfa/reset/",
        {"reason": "Video call with photo ID check"},
    )
    assert not Authenticator.objects.filter(user=team["staff"]).exists()
    assert not RecoveryCode.objects.filter(user=team["staff"]).exists()
    assert staff_client.get("/account/").status_code == 302, "their sessions ended"
    assert RoleAssignment.objects.active().filter(user=team["staff"], role="staff").exists()
    assert _events(EventType.MFA_RESET) == 1


def test_mfa_reset_requires_a_reason(team):
    client = Client()
    login(client, team["admin"].email)
    client.post(f"/staff/users/{team['staff'].public_id}/mfa/reset/", {"reason": "ok"})
    assert Authenticator.objects.filter(user=team["staff"]).exists()


def test_nobody_resets_their_own_mfa_or_without_permission(team):
    admin_client = Client()
    login(admin_client, team["admin"].email)
    own = admin_client.post(
        f"/staff/users/{team['admin'].public_id}/mfa/reset/", {"reason": "Self service attempt"}
    )
    assert own.status_code == 404
    staff_client = Client()
    login(staff_client, team["staff"].email)
    other = staff_client.post(
        f"/staff/users/{team['admin'].public_id}/mfa/reset/", {"reason": "Not allowed at all"}
    )
    assert other.status_code == 403
    assert Authenticator.objects.filter(user=team["admin"]).exists()


def test_cli_reset_is_audited_and_grants_nothing(team):
    call_command(
        "reset_mfa", "--email", team["admin"].email, "--reason", "In-person ID check", "--yes"
    )
    assert not Authenticator.objects.filter(user=team["admin"]).exists()
    assert _events(EventType.MFA_RESET) == 1
    fresh = User.objects.get(pk=team["admin"].pk)
    assert not has_perm(fresh, Perm.ROLES_ASSIGN)


def test_cli_reset_rejects_missing_reason(team):
    with pytest.raises(CommandError):
        call_command("reset_mfa", "--email", team["admin"].email, "--reason", "x", "--yes")


# ---------------------------------------------------------------- hygiene


def test_no_secret_or_code_reaches_audit_or_logs(make_user, caplog):
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    codes = mfa.generate_recovery_codes(admin)
    client = Client()
    login_password_only(client, admin.email)
    client.post("/account/2fa/authenticate/", {"code": "123456"})
    client.post("/account/2fa/authenticate/", {"code": codes[1]})
    rows = json.dumps(list(AuditEvent.objects.values()), default=str)
    for secret in (TOTP_SECRET, "123456", codes[1], codes[1].replace("-", "")):
        assert secret not in rows
        assert secret not in caplog.text


def test_activation_page_has_qr_and_no_inline_script(make_user):
    founder = make_user()
    client = Client()
    login(client, founder.email)
    html = client.get("/account/2fa/totp/activate/").content.decode()
    assert 'class="qr"' in html
    assert "data:image/svg+xml" in html
    assert not re.search(r"<script(?![^>]*\bsrc=)(?![^>]*application/json)", html)


def test_step_up_window_is_enforced_by_time(make_user, settings):
    settings.MFA_STEP_UP_MAX_AGE = 1
    admin = make_user("admin@example.test", roles=(Role.ADMINISTRATOR,))
    client = Client()
    login(client, admin.email)
    with mock.patch("apps.access.middleware.time.time", return_value=time.time() + 5):
        response = client.post("/account/security/recovery-codes/")
    assert response["Location"].startswith("/account/2fa/reauthenticate/")


def test_add_totp_helper_is_synthetic(make_user):
    user = make_user("plain@example.test")
    add_totp(user)
    from apps.accounts.secret_box import decrypt

    stored = Authenticator.objects.get(user=user).data["secret"]
    assert stored != TOTP_SECRET, "stored encrypted, never in plaintext"
    assert decrypt(stored) == TOTP_SECRET
