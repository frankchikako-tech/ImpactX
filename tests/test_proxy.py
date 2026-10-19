"""Client-IP resolution and proxy-configuration checks (ADR-024).

allauth resolves the client IP: with ALLAUTH_TRUSTED_PROXY_COUNT=N>0 it takes
the N-th entry from the right of X-Forwarded-For (the address our own proxy
appended); with 0 it ignores the header and uses REMOTE_ADDR.
"""

from __future__ import annotations

from typing import Any

import pytest
from allauth.account.adapter import get_adapter
from django.core.checks import run_checks
from django.core.exceptions import ImproperlyConfigured
from django.test import RequestFactory, override_settings

from apps.audit.services import _client_ip

RF = RequestFactory()


def _ip(**meta: Any) -> str:
    return str(get_adapter().get_client_ip(RF.get("/", **meta)))


def test_direct_requests_ignore_forwarded_headers():
    assert _ip(REMOTE_ADDR="198.51.100.4", HTTP_X_FORWARDED_FOR="203.0.113.9") == "198.51.100.4"


@override_settings(ALLAUTH_TRUSTED_PROXY_COUNT=1)
def test_one_trusted_proxy_uses_the_address_it_appended():
    # The proxy appends the real client; anything to its left is client-supplied.
    assert _ip(REMOTE_ADDR="10.0.0.2", HTTP_X_FORWARDED_FOR="1.2.3.4, 203.0.113.9") == "203.0.113.9"


@override_settings(ALLAUTH_TRUSTED_PROXY_COUNT=1)
def test_trusted_proxy_without_header_falls_back_to_peer_address():
    assert _ip(REMOTE_ADDR="10.0.0.2") == "10.0.0.2"


@override_settings(ALLAUTH_TRUSTED_PROXY_COUNT=2)
def test_too_few_forwarded_hops_is_a_configuration_error():
    """allauth raises when the header has fewer hops than configured (a request
    that bypassed the proxy). The app must only be reachable through the proxy."""
    with pytest.raises(ImproperlyConfigured):
        _ip(REMOTE_ADDR="10.0.0.2", HTTP_X_FORWARDED_FOR="203.0.113.9")


@override_settings(ALLAUTH_TRUSTED_PROXY_COUNT=2)
def test_audit_ip_resolution_never_crashes_on_bad_forwarding():
    request = RF.get("/", REMOTE_ADDR="10.0.0.2", HTTP_X_FORWARDED_FOR="203.0.113.9")
    assert _client_ip(request) == "10.0.0.2"


def _ids() -> set[str]:
    return {m.id for m in run_checks(include_deployment_checks=True) if m.id}


@pytest.mark.django_db
@override_settings(SECURE_PROXY_SSL_HEADER=("HTTP_X_FORWARDED_PROTO", "https"))
def test_check_warns_when_proxy_trusted_but_ips_are_not():
    assert "impactx.W002" in _ids()


@pytest.mark.django_db
@override_settings(ALLAUTH_TRUSTED_PROXY_COUNT=1)
def test_check_warns_when_proxy_count_set_without_https_trust():
    assert "impactx.W003" in _ids()


@pytest.mark.django_db
@override_settings(
    ALLAUTH_TRUSTED_PROXY_COUNT=1, SECURE_PROXY_SSL_HEADER=("HTTP_X_FORWARDED_PROTO", "https")
)
def test_consistent_proxy_settings_raise_no_proxy_warnings():
    assert not _ids() & {"impactx.W002", "impactx.W003", "impactx.W004"}


@pytest.mark.django_db
@override_settings(ALLAUTH_TRUSTED_CLIENT_IP_HEADER="X-Real-IP")
def test_check_warns_about_verbatim_client_ip_header():
    assert "impactx.W004" in _ids()


@pytest.mark.django_db
def test_direct_deployment_raises_no_proxy_warnings():
    assert not _ids() & {"impactx.W002", "impactx.W003", "impactx.W004"}
