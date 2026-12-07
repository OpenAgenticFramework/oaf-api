# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf.dequeue_event_job`` and ``oaf.finish_event_job`` (``oaf/0020``), as ``oaf_worker``.

``oaf_worker`` is the login of four processes, so the finish must answer to the **job's own**
credential and nothing else: another job's credential, a credential of another kind, a stale one
after the lease was taken again, and no credential at all are each refused.
"""

import hashlib
import uuid
from collections.abc import Iterator

import psycopg
import pytest

from tests.dbsupport import Install

pytestmark = pytest.mark.usefixtures("install")

SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
T_A = uuid.UUID(int=0xE1)
T_B = uuid.UUID(int=0xE2)


@pytest.fixture
def worker(install: Install, fresh_db: str) -> Iterator[psycopg.Connection]:
    with psycopg.connect(install.url("oaf_worker", fresh_db), autocommit=True) as conn:
        yield conn


def _job(su: psycopg.Connection, tenant: uuid.UUID, consumer: str = "m13") -> uuid.UUID:
    row = su.execute(
        "INSERT INTO oaf.jobs (tenant_id, kind, consumer, event_id) "
        "VALUES (%s, 'event', %s, gen_random_uuid()) RETURNING id",
        (tenant, consumer),
    ).fetchone()
    assert row is not None
    return uuid.UUID(str(row[0]))


def _dequeue(worker: psycopg.Connection, consumer: str = "m13") -> tuple[uuid.UUID, uuid.UUID, str]:
    row = worker.execute(
        "SELECT job_id, job_tenant_id, credential FROM oaf.dequeue_event_job(%s)", (consumer,)
    ).fetchone()
    assert row is not None
    return row[0], row[1], row[2]


def _finish(
    worker: psycopg.Connection, value: str | None, tenant: uuid.UUID, job: uuid.UUID, ok: bool
) -> str:
    """The finish in one transaction scoped to ``value``; the outcome, or the SQLSTATE refused."""
    hashed = "" if value is None else hashlib.sha256(value.encode()).hexdigest()
    try:
        with worker.transaction():
            worker.execute(SCOPE, (hashed, str(tenant)))
            row = worker.execute("SELECT oaf.finish_event_job(%s, %s)", (job, ok)).fetchone()
    except psycopg.Error as exc:
        return f"refused {exc.sqlstate}"
    assert row is not None
    return str(row[0])


def _state(su: psycopg.Connection, job: uuid.UUID) -> tuple[str, int]:
    row = su.execute("SELECT state, attempts FROM oaf.jobs WHERE id = %s", (job,)).fetchone()
    assert row is not None
    return row[0], row[1]


def test_dequeue_takes_one_consumers_due_jobs_with_a_credential_naming_the_job(
    superuser: psycopg.Connection, worker: psycopg.Connection
) -> None:
    other = _job(superuser, T_A, "m14")
    job = _job(superuser, T_A)
    taken, tenant, value = _dequeue(worker)
    assert (taken, tenant) == (job, T_A)
    assert value.startswith(f"oafj_ten_{T_A.hex}_")
    row = superuser.execute(
        "SELECT kind, tenant_id, subject_id, expires_at <= now() + interval '15 minutes' "
        "FROM oaf.credentials WHERE hash = %s",
        (hashlib.sha256(value.encode()).hexdigest(),),
    ).fetchone()
    assert row == ("job", T_A, job, True)
    # The other consumer's job is not this worker's, and nothing else is due.
    assert worker.execute("SELECT * FROM oaf.dequeue_event_job('m13')").fetchone() is None
    assert _state(superuser, other) == ("queued", 0)
    with pytest.raises(psycopg.errors.InvalidParameterValue):
        worker.execute("SELECT * FROM oaf.dequeue_event_job('nobody')")


def test_the_generic_dequeue_no_longer_takes_event_jobs(
    superuser: psycopg.Connection, worker: psycopg.Connection
) -> None:
    job = _job(superuser, T_A)
    assert worker.execute("SELECT * FROM oaf.dequeue_job()").fetchone() is None
    assert _state(superuser, job) == ("queued", 0)


def test_only_the_jobs_own_live_credential_finishes_it(
    superuser: psycopg.Connection, worker: psycopg.Connection
) -> None:
    job_a = _job(superuser, T_A)
    job_b = _job(superuser, T_B)
    _, _, value_a = _dequeue(worker)
    _, _, value_b = _dequeue(worker)
    superuser.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at) "
        "VALUES (%s, %s, 'session', now() + interval '15 minutes')",
        (hashlib.sha256(b"a-session").hexdigest(), T_A),
    )
    # Another job's credential, in its own tenant and in the job's.
    assert _finish(worker, value_b, T_B, job_a, True) == "refused 42501"
    assert _finish(worker, value_b, T_A, job_a, True) == "refused 42501"
    # A credential of another kind in the job's tenant, and no credential at all.
    assert _finish(worker, "a-session", T_A, job_a, True) == "refused 42501"
    assert _finish(worker, None, T_A, job_a, True) == "refused 42501"
    assert _state(superuser, job_a) == ("taken", 1)
    # The job's own credential, once; the job is no longer taken after that.
    assert _finish(worker, value_a, T_A, job_a, True) == "done"
    assert _finish(worker, value_a, T_A, job_a, True) == "refused 42501"
    assert _state(superuser, job_a) == ("done", 1)
    assert _state(superuser, job_b) == ("taken", 1)


def test_a_lease_that_ran_out_is_taken_again_and_the_old_credential_cannot_finish(
    superuser: psycopg.Connection, worker: psycopg.Connection
) -> None:
    job = _job(superuser, T_A)
    _, _, first = _dequeue(worker)
    assert worker.execute("SELECT * FROM oaf.dequeue_event_job('m13')").fetchone() is None
    # Lapsed, but inside the first attempt's back-off (5 s): not yet.
    superuser.execute("UPDATE oaf.jobs SET lease_until = now() - interval '1 second'")
    assert worker.execute("SELECT * FROM oaf.dequeue_event_job('m13')").fetchone() is None
    superuser.execute("UPDATE oaf.jobs SET lease_until = now() - interval '6 seconds'")
    taken, _, second = _dequeue(worker)
    assert taken == job and second != first
    assert _finish(worker, first, T_A, job, True) == "refused 42501"
    assert _finish(worker, second, T_A, job, True) == "done"
    assert _state(superuser, job) == ("done", 2)


def test_a_job_whose_holder_never_finishes_backs_off_and_the_tenth_lapse_cancels(
    superuser: psycopg.Connection, worker: psycopg.Connection
) -> None:
    """A handler that hangs or kills its process never reaches the finish. The dequeue counts
    those attempts too: each lapsed lease waits out the back-off, and the tenth is cancelled."""
    job = _job(superuser, T_A)
    _dequeue(worker)
    for attempt in range(1, 10):
        backoff = min(5 * 2 ** (attempt - 1), 3600)
        superuser.execute(
            "UPDATE oaf.jobs SET lease_until = now() - make_interval(secs => %s)", (backoff - 2,)
        )
        assert worker.execute("SELECT * FROM oaf.dequeue_event_job('m13')").fetchone() is None
        superuser.execute(
            "UPDATE oaf.jobs SET lease_until = now() - make_interval(secs => %s)", (backoff + 1,)
        )
        _dequeue(worker)
        assert _state(superuser, job) == ("taken", attempt + 1)
    superuser.execute("UPDATE oaf.jobs SET lease_until = now() - interval '2 hours'")
    assert worker.execute("SELECT * FROM oaf.dequeue_event_job('m13')").fetchone() is None
    assert _state(superuser, job) == ("cancelled", 10)


def test_a_failure_backs_off_and_the_tenth_cancels(
    superuser: psycopg.Connection, worker: psycopg.Connection
) -> None:
    job = _job(superuser, T_A)
    delays = []
    for attempt in range(1, 11):
        superuser.execute("UPDATE oaf.jobs SET not_before = now() - interval '1 second'")
        _, _, value = _dequeue(worker)
        outcome = _finish(worker, value, T_A, job, False)
        row = superuser.execute(
            "SELECT state, attempts, extract(epoch FROM not_before - now())::int FROM oaf.jobs "
            "WHERE id = %s",
            (job,),
        ).fetchone()
        assert row is not None
        if attempt < 10:
            assert (outcome, row[0], row[1]) == ("queued", "queued", attempt)
            delays.append(row[2])
            # Not due until the back-off has passed.
            assert worker.execute("SELECT * FROM oaf.dequeue_event_job('m13')").fetchone() is None
        else:
            assert (outcome, row[0], row[1], row[2]) == ("cancelled", "cancelled", 10, None)
    assert delays == [5, 10, 20, 40, 80, 160, 320, 640, 1280]
