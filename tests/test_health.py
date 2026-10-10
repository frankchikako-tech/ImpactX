from unittest import mock

import pytest
from django.db.utils import OperationalError


def test_liveness_ok(client):
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert "no-store" in response["Cache-Control"]


@pytest.mark.django_db
def test_readiness_ok(client):
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


@pytest.mark.django_db
def test_readiness_reports_unavailable_without_leaking_details(client):
    with mock.patch(
        "apps.core.views.connection.cursor", side_effect=OperationalError("secret-db-host:5432")
    ):
        response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "unavailable"}
    assert b"secret-db-host" not in response.content


def test_health_supports_head_and_rejects_post(client):
    assert client.head("/health/live").status_code == 200
    assert client.post("/health/live").status_code == 405
