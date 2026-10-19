"""PostgreSQL-only: a recovery code redeemed concurrently from two independent
database connections succeeds exactly once (ADR-018, OPERATIONS §12).

Design notes
* Each worker runs in its own thread, so Django gives it its own database
  connection (a separate PostgreSQL backend/session). Workers run in autocommit
  mode or in explicit transactions; nothing is shared with the test's own
  connection, which stays inside pytest-django's rollback-only transaction.
* Isolation level: PostgreSQL's default READ COMMITTED, which is also what
  production uses. The second UPDATE blocks on the first one's row lock and,
  after the first commits, re-evaluates `used_at IS NULL` and matches nothing.
* Fixture rows are created and removed through committed worker connections.
  No table is flushed or truncated, so the append-only audit trigger is never
  touched or weakened (redeeming a code writes no audit rows).

Skipped on SQLite: it has no row-level locking or concurrent writers, so this
would not test the property. Do not treat a local skip as a pass.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

import pytest
from django.db import connection, connections, transaction

from apps.accounts import mfa
from apps.accounts.models import RecoveryCode, User

from .conftest import add_totp

pytestmark = [
    pytest.mark.django_db,
    pytest.mark.skipif(
        connection.vendor != "postgresql",
        reason="needs PostgreSQL row locking and concurrent connections; SQLite cannot test this",
    ),
]

JOIN_TIMEOUT = 15


def _run_in_thread(fn: Callable[[], Any]) -> Any:
    """Run `fn` on a fresh thread (hence a fresh DB connection) and return its result."""
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # surface worker errors in the test thread
            box["error"] = exc
        finally:
            connections.close_all()

    worker = threading.Thread(target=target)
    worker.start()
    worker.join(JOIN_TIMEOUT)
    assert not worker.is_alive(), "worker thread hung"
    if "error" in box:
        raise box["error"]
    return box.get("value")


@pytest.fixture
def committed_codes():
    """A user with an authenticator and recovery codes, committed via a separate
    connection so every worker connection can see them; removed afterwards."""
    email = f"concurrency-{uuid.uuid4().hex[:10]}@example.test"

    def create() -> tuple[int, list[str]]:
        user = User.objects.create_user(email, "synthetic-Passw0rd-for-tests")
        add_totp(user)
        return user.pk, mfa.generate_recovery_codes(user)

    user_pk, codes = _run_in_thread(create)
    yield user_pk, codes

    def cleanup() -> None:
        RecoveryCode.objects.filter(user_id=user_pk).delete()
        User.objects.filter(pk=user_pk).delete()  # cascades to authenticators

    _run_in_thread(cleanup)


def _start_workers(*fns: Callable[[], None]) -> list[BaseException]:
    """Run each fn on its own thread (own DB connection); return worker errors."""
    errors: list[BaseException] = []
    lock = threading.Lock()

    def wrap(fn: Callable[[], None]) -> Callable[[], None]:
        def target() -> None:
            try:
                fn()
            except BaseException as exc:  # surfaced to the test thread below
                with lock:
                    errors.append(exc)
            finally:
                connections.close_all()

        return target

    threads = [threading.Thread(target=wrap(fn)) for fn in fns]
    for t in threads:
        t.start()
    for t in threads:
        t.join(JOIN_TIMEOUT)
    assert not any(t.is_alive() for t in threads), "worker thread hung"
    return errors


def test_contended_redemption_succeeds_exactly_once(committed_codes):
    user_pk, codes = committed_codes
    code = codes[0]
    first_updated = threading.Event()
    second_started = threading.Event()
    results: dict[str, Any] = {}

    def holder() -> None:
        try:
            user = User.objects.get(pk=user_pk)
            with transaction.atomic():
                results["a"] = mfa.consume_recovery_code(user, code)
                first_updated.set()
                second_started.wait(JOIN_TIMEOUT)
                time.sleep(0.5)  # keep the row lock while B is blocked
        finally:
            first_updated.set()  # never leave the contender waiting on a failure

    def contender() -> None:
        try:
            user = User.objects.get(pk=user_pk)
            first_updated.wait(JOIN_TIMEOUT)
        finally:
            second_started.set()
        started = time.monotonic()
        results["b"] = mfa.consume_recovery_code(user, code)
        results["b_waited"] = time.monotonic() - started

    errors = _start_workers(holder, contender)
    if errors:
        raise errors[0]

    assert results["a"] is True
    assert results["b"] is False, "the second connection must be rejected"
    assert results["b_waited"] >= 0.3, "B should have blocked on A's row lock"

    def used_count() -> int:
        return RecoveryCode.objects.filter(user_id=user_pk, used_at__isnull=False).count()

    assert _run_in_thread(used_count) == 1


def test_simultaneous_redemption_succeeds_exactly_once(committed_codes):
    user_pk, codes = committed_codes
    code = codes[1]
    barrier = threading.Barrier(2)
    outcomes: list[bool] = []
    lock = threading.Lock()

    def worker() -> None:
        user = User.objects.get(pk=user_pk)
        barrier.wait(JOIN_TIMEOUT)
        ok = mfa.consume_recovery_code(user, code)
        with lock:
            outcomes.append(ok)

    errors = _start_workers(worker, worker)
    if errors:
        raise errors[0]
    assert sorted(outcomes) == [False, True]


def test_workers_use_independent_database_sessions(committed_codes):
    def backend_pid() -> int:
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_backend_pid()")
            return int(cursor.fetchone()[0])

    pids = {_run_in_thread(backend_pid), _run_in_thread(backend_pid)}
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_backend_pid()")
        pids.add(int(cursor.fetchone()[0]))
    assert len(pids) == 3, "each thread must have its own PostgreSQL backend"
