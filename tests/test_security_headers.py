import pytest


@pytest.fixture
def home(client):
    return client.get("/")


def _csp(response) -> dict[str, list[str]]:
    directives = {}
    for part in response["Content-Security-Policy"].split(";"):
        name, *values = part.strip().split()
        directives[name] = values
    return directives


def test_strict_content_security_policy(home):
    csp = _csp(home)
    assert csp["default-src"] == ["'none'"]
    assert csp["frame-ancestors"] == ["'none'"]
    assert csp["object-src"] == ["'none'"]
    assert csp["base-uri"] == ["'none'"]
    assert csp["form-action"] == ["'self'"]
    for directive in ("script-src", "style-src"):
        assert "'unsafe-inline'" not in csp[directive]
        assert "'unsafe-eval'" not in csp[directive]
        assert not [v for v in csp[directive] if v.startswith("http") or v == "*"]


def test_standard_security_headers(home):
    assert home["X-Frame-Options"] == "DENY"
    assert home["X-Content-Type-Options"] == "nosniff"
    assert home["Referrer-Policy"] == "same-origin"
    assert home["Cross-Origin-Opener-Policy"] == "same-origin"
    assert home["Cross-Origin-Resource-Policy"] == "same-origin"
    assert "camera=()" in home["Permissions-Policy"]


def test_request_id_generated(home):
    assert len(home["X-Request-ID"]) == 32


def test_safe_upstream_request_id_is_propagated(client):
    response = client.get("/health/live", HTTP_X_REQUEST_ID="abc123-upstream_ID")
    assert response["X-Request-ID"] == "abc123-upstream_ID"


@pytest.mark.parametrize("bad", ["x" * 200, "bad id\nInjected: 1", "<script>", "short"])
def test_unsafe_upstream_request_id_is_replaced(client, bad):
    response = client.get("/health/live", HTTP_X_REQUEST_ID=bad)
    assert response["X-Request-ID"] != bad
    assert len(response["X-Request-ID"]) == 32


def test_disallowed_host_rejected(client):
    response = client.get("/", HTTP_HOST="evil.example.test")
    assert response.status_code == 400


@pytest.mark.django_db
def test_authenticated_responses_are_not_cached(client, django_user_model):
    user = django_user_model.objects.create_user("founder@example.test", "synthetic-pass-123!")
    client.force_login(user)
    assert client.get("/")["Cache-Control"] == "no-store"
