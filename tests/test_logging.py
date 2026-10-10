import json
import logging

from apps.core.logging import REDACTED, JSONFormatter, RedactSecretsFilter, RequestIDFilter


def _record(msg, *args, **extra):
    record = logging.LogRecord("impactx.test", logging.INFO, __file__, 1, msg, args, None)
    for key, value in extra.items():
        setattr(record, key, value)
    return record


def _process(record):
    RequestIDFilter().filter(record)
    RedactSecretsFilter().filter(record)
    return json.loads(JSONFormatter().format(record))


def test_inline_secrets_are_redacted():
    out = _process(_record("login password=hunter2-secret api_key: sk-live-abc token='t0k3n'"))
    assert "hunter2-secret" not in out["msg"]
    assert "sk-live-abc" not in out["msg"]
    assert "t0k3n" not in out["msg"]
    assert out["msg"].count(REDACTED) == 3


def test_bearer_tokens_are_redacted():
    out = _process(_record("Authorization header was Bearer eyJhbGciOi.abc.def"))
    assert "eyJhbGciOi" not in out["msg"]


def test_sensitive_extra_fields_are_redacted_recursively():
    out = _process(
        _record(
            "event",
            session_key="abc",
            payload={"user": "u1", "password": "p", "nested": {"csrf": "x"}},
        )
    )
    assert out["session_key"] == REDACTED
    assert out["payload"]["password"] == REDACTED
    assert out["payload"]["nested"]["csrf"] == REDACTED
    assert out["payload"]["user"] == "u1"


def test_args_are_redacted_after_formatting():
    out = _process(_record("value %s", "secret=abc123"))
    assert "abc123" not in out["msg"]


def test_json_output_has_request_id_and_level():
    out = _process(_record("hello"))
    assert out["level"] == "INFO"
    assert out["request_id"] == "-"
    assert out["msg"] == "hello"
