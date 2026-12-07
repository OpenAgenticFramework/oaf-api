# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Firing jobs carry their binding (oaf-api#421): ``oaf/0025_firing_jobs`` and A95's firing key.

Every triggered start runs under a ``job`` credential bound to its firing, and an unbound ``job``
cannot start a run (M01 *Amendments (2026-11-17, oaf-api#420)*). What is measured here, at the
database, as the logins that call each function:

* A169 ``oaf.enqueue_firing_job_row`` is M11's definer owner's alone, refuses every shape the
  amendment rules out, and writes one job per (tenant, trigger, kind, key): a slot is one job;
* ``oaf.dequeue_firing_job`` takes only its own kind and mints a credential bound to the job row,
  scope ``{trigger_id, firing_key}`` (``{trigger_id[, secret_id]}`` for a watcher poll), subject the
  job, at most 15 minutes; ``oaf.dequeue_job()`` never takes a firing job;
* ``oaf.finish_firing_job`` is refused under any credential but the job's own, and revokes it;
  a lapsed lease is taken again with a new credential and the old one revoked;
* A95 writes the firing key A97 answers into a webhook firing's scope, and still mints the
  trigger-only scope against an A97 that answers none.
"""

import uuid
from typing import Any

import psycopg
import pytest
from psycopg import errors

from oaf_api.db.guard.manifest import M11_DEFINER, TRIGGERS_WORKER
from tests.m01.harness import STANDIN_SOURCES

from .conftest import Install, admin

TENANT = uuid.UUID(int=0x421A)
OTHER = uuid.UUID(int=0x421B)
TRIGGER = uuid.UUID(int=0x421C)
OTHER_TRIGGER = uuid.UUID(int=0x421D)
SECRET = uuid.UUID(int=0x421E)
SLOT = "schedule:2026-11-17T12:00:00Z"
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"
ENQUEUE = "SELECT oaf.enqueue_firing_job_row(%s, %s, %s, %s, %s)"
# oaf-api#566: the six-argument form, whose sixth is the connection a connector watcher polls. The
# five-argument call above is kept exactly as it was: 0032 drops the five-argument *function*, so
# that call now resolves here, and a test that stopped making it would stop measuring the drop.
ENQUEUE_CONN = "SELECT oaf.enqueue_firing_job_row(%s, %s, %s, %s, %s, %s)"
DEQUEUE_CONN = (
    "SELECT job_id, trigger_id, secret_id, connection_id, credential "
    "FROM oaf.dequeue_firing_job(%s)"
)
CONNECTION = uuid.UUID(int=0x566A)
DEQUEUE = (
    "SELECT job_id, job_tenant_id, trigger_id, firing_key, secret_id, attempts, credential "
    "FROM oaf.dequeue_firing_job(%s)"
)
FINISH = "SELECT oaf.finish_firing_job(%s, %s)"
# The trigger service's firing login (oaf-triggers#24), the one session user the dequeue and the
# finish admit.
FIRING_LOGIN = TRIGGERS_WORKER


@pytest.fixture
def tenants(superuser: psycopg.Connection) -> psycopg.Connection:
    for tenant in (TENANT, OTHER):
        superuser.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active')", (tenant,)
        )
    return superuser


def _as(database: str, role: str, statement: str, params: tuple[Any, ...]) -> list[Any]:
    """One committed transaction as ``role``."""
    with admin(database) as conn:
        conn.autocommit = False
        conn.execute(f'SET LOCAL ROLE "{role}"')  # type: ignore[arg-type]
        rows = conn.execute(statement, params).fetchall()  # type: ignore[arg-type]
        conn.commit()
    return rows


def _scoped(
    database: str,
    install: Install,
    credential: str,
    tenant: uuid.UUID,
    statement: str,
    params: tuple[Any, ...],
) -> list[Any]:
    """One committed transaction as the trigger service's firing login, scoped to a bearer
    value."""
    import hashlib

    hashed = hashlib.sha256(credential.encode()).hexdigest()
    with psycopg.connect(install.url(FIRING_LOGIN, database)) as conn:
        conn.execute(SCOPE, (hashed, str(tenant)))
        rows = conn.execute(statement, params).fetchall()  # type: ignore[arg-type]
        conn.commit()
    return rows


def _enqueue(
    database: str,
    kind: str,
    key: str | None = SLOT,
    *,
    tenant: uuid.UUID = TENANT,
    trigger: uuid.UUID = TRIGGER,
    secret: uuid.UUID | None = None,
) -> uuid.UUID:
    [(job,)] = _as(database, M11_DEFINER, ENQUEUE, (tenant, kind, trigger, key, secret))
    return job  # type: ignore[no-any-return]


INSTALL: list[Install] = []


@pytest.fixture(autouse=True)
def _install(install: Install) -> None:
    INSTALL[:] = [install]


def _login(database: str, role: str, statement: str, params: tuple[Any, ...]) -> list[Any]:
    """One committed transaction as the login ``role`` itself (``session_user``)."""
    with psycopg.connect(INSTALL[0].url(role, database)) as conn:
        rows = conn.execute(statement, params).fetchall()  # type: ignore[arg-type]
        conn.commit()
    return rows


def _take(database: str, kind: str) -> tuple[Any, ...] | None:
    rows = _login(database, FIRING_LOGIN, DEQUEUE, (kind,))
    return tuple(rows[0]) if rows else None


def _credential_row(conn: psycopg.Connection, value: str) -> tuple[Any, ...]:
    import hashlib

    row = conn.execute(
        "SELECT tenant_id, kind, subject_id, bound_source_kind, bound_source_id, bound_scope, "
        "revoked, expires_at <= now() + interval '15 minutes' FROM oaf.credentials "
        "WHERE hash = %s",
        (hashlib.sha256(value.encode()).hexdigest(),),
    ).fetchone()
    assert row is not None
    return tuple(row)


# --- A169 -----------------------------------------------------------------------------------------


def test_enqueue_firing_job_row_is_m11s_definer_owners_alone(
    tenants: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """Every login bootstrap wrote a password for is refused for want of ``EXECUTE``; M11's
    definer owner (no login) is the one grantee, so a job carrying a binding can only come from
    M11's own enqueue definers."""
    logins = sorted(set(install.passwords) - {"oaf_owner"})
    assert "oaf_app" in logins and "oaf_worker" in logins
    for role in logins:
        with psycopg.connect(install.url(role, fresh_db)) as conn:
            with pytest.raises(errors.InsufficientPrivilege) as refused:
                conn.execute(ENQUEUE, (TENANT, "schedule_firing", TRIGGER, SLOT, None))
            assert str(refused.value).startswith("permission denied"), role
    # The **six**-argument signature, which oaf/0032 created: the five-argument one it dropped took
    # 0026's grant with it, so this is also the assertion that 0032 granted it again. Read as a
    # signature rather than by name: a grant on a function nobody can resolve is dead letter.
    [(grantees,)] = tenants.execute(
        "SELECT array_agg(grantee::regrole::text ORDER BY grantee::regrole::text) "
        "FROM pg_proc p, aclexplode(p.proacl) a "
        "WHERE p.oid = 'oaf.enqueue_firing_job_row(uuid,text,uuid,text,uuid,uuid)'::regprocedure "
        "AND a.privilege_type = 'EXECUTE'"
    ).fetchall()
    assert grantees == [M11_DEFINER, "oaf_minting"]  # the grantee, and the owner's own entry
    # And the five-argument signature is gone, so a five-argument call is unambiguous.
    [(five,)] = tenants.execute(
        "SELECT count(*) FROM pg_proc p WHERE p.pronamespace = 'oaf'::regnamespace "
        "AND p.proname = 'enqueue_firing_job_row' AND p.pronargs = 5"
    ).fetchall()
    assert five == 0
    assert isinstance(_enqueue(fresh_db, "schedule_firing"), uuid.UUID)


@pytest.mark.parametrize(
    ("kind", "key", "secret"),
    [
        ("event", SLOT, None),
        ("tenant_job", SLOT, None),
        ("schedule_firing", None, None),
        ("schedule_firing", "", None),
        ("schedule_firing", SLOT, SECRET),
        ("email_firing", None, None),
        ("test_firing", None, None),
        ("watcher_poll", "watcher:item", None),
    ],
    ids=[
        "event",
        "tenant-job",
        "no-key",
        "empty-key",
        "secret",
        "email-no-key",
        "test-no-key",
        "watcher-key",
    ],
)
def test_enqueue_firing_job_row_refuses_what_the_amendment_rules_out(
    tenants: psycopg.Connection, fresh_db: str, kind: str, key: str | None, secret: uuid.UUID | None
) -> None:
    with pytest.raises(psycopg.Error) as refused:
        _as(fresh_db, M11_DEFINER, ENQUEUE, (TENANT, kind, TRIGGER, key, secret))
    assert refused.value.sqlstate == "22023", refused.value
    [(count,)] = tenants.execute("SELECT count(*) FROM oaf.jobs").fetchall()
    assert count == 0


def test_a_schedule_slot_is_one_job_however_often_it_is_enqueued(
    tenants: psycopg.Connection, fresh_db: str
) -> None:
    first = _enqueue(fresh_db, "schedule_firing")
    assert _enqueue(fresh_db, "schedule_firing") == first
    # Another tenant's, another trigger's and another slot's are their own jobs.
    others = {
        _enqueue(fresh_db, "schedule_firing", tenant=OTHER),
        _enqueue(fresh_db, "schedule_firing", trigger=OTHER_TRIGGER),
        _enqueue(fresh_db, "schedule_firing", "schedule:2026-11-17T12:05:00Z"),
    }
    assert first not in others and len(others) == 3
    [(count,)] = tenants.execute("SELECT count(*) FROM oaf.jobs").fetchall()
    assert count == 4


# --- the dequeue ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "key"),
    [
        ("schedule_firing", SLOT),
        ("email_firing", "email:message-1"),
        ("test_firing", "test:t1"),
    ],
)
def test_a_firing_jobs_credential_is_bound_to_its_trigger_and_key(
    tenants: psycopg.Connection, fresh_db: str, kind: str, key: str
) -> None:
    job = _enqueue(fresh_db, kind, key)
    taken = _take(fresh_db, kind)
    assert taken is not None
    job_id, tenant, trigger, firing_key, secret, attempts, value = taken
    assert (job_id, tenant, trigger, firing_key, secret, attempts) == (
        job,
        TENANT,
        TRIGGER,
        key,
        None,
        1,
    )
    assert value.startswith(f"oafj_ten_{TENANT.hex}_")
    owner, credential_kind, subject, source_kind, source_id, scope, revoked, within = (
        _credential_row(tenants, value)
    )
    assert (owner, credential_kind, subject, source_kind, source_id, revoked, within) == (
        TENANT,
        "job",
        job,
        kind,
        job,
        False,
        True,
    )
    assert scope == {"trigger_id": str(TRIGGER), "firing_key": key}
    assert _take(fresh_db, kind) is None  # taken once


def test_a_watcher_polls_credential_names_its_trigger_and_at_most_its_one_secret(
    tenants: psycopg.Connection, fresh_db: str
) -> None:
    _enqueue(fresh_db, "watcher_poll", None, secret=SECRET)
    taken = _take(fresh_db, "watcher_poll")
    assert taken is not None and taken[3] is None and taken[4] == SECRET
    assert _credential_row(tenants, taken[6])[5] == {
        "trigger_id": str(TRIGGER),
        "secret_id": str(SECRET),
    }
    _enqueue(fresh_db, "watcher_poll", None, trigger=OTHER_TRIGGER)
    bare = _take(fresh_db, "watcher_poll")
    assert bare is not None
    assert _credential_row(tenants, bare[6])[5] == {"trigger_id": str(OTHER_TRIGGER)}


def test_a_connector_watcher_polls_credential_names_its_connection(
    tenants: psycopg.Connection, fresh_db: str
) -> None:
    """oaf-api#566 (M11 P4S-30): a connector watcher's poll carries the connection M11's own
    definer read from its ``watchers`` row into the **bound scope**, beside the trigger and the
    secret, and the dequeue answers it so the worker needs no read of ``oaf.jobs``. That scope is
    what M5's ``get_watcher_connection`` compares a request against."""
    _as(
        fresh_db,
        M11_DEFINER,
        ENQUEUE_CONN,
        (TENANT, "watcher_poll", TRIGGER, None, SECRET, CONNECTION),
    )
    [taken] = _login(fresh_db, FIRING_LOGIN, DEQUEUE_CONN, ("watcher_poll",))
    assert (taken[2], taken[3]) == (SECRET, CONNECTION)
    assert _credential_row(tenants, taken[4])[5] == {
        "trigger_id": str(TRIGGER),
        "secret_id": str(SECRET),
        "connection_id": str(CONNECTION),
    }


def test_a_sample_watchers_poll_still_names_no_connection(
    tenants: psycopg.Connection, fresh_db: str
) -> None:
    """The control for the test above, and the case the table admits on purpose: the credential-free
    sample watcher polls a URL, so its poll names no connection and its scope carries none. Without
    this, a binding that always carried a key would satisfy the assertion above."""
    _enqueue(fresh_db, "watcher_poll", None)
    [taken] = _login(fresh_db, FIRING_LOGIN, DEQUEUE_CONN, ("watcher_poll",))
    assert (taken[2], taken[3]) == (None, None)
    assert _credential_row(tenants, taken[4])[5] == {"trigger_id": str(TRIGGER)}


def test_a_five_argument_enqueue_still_works_after_the_drop(
    tenants: psycopg.Connection, fresh_db: str
) -> None:
    """``oaf/0032`` **drops** the five-argument A169 and creates a six-argument one whose last
    parameter defaults, because keeping both would make every five-argument call ambiguous -- and
    M11's own ``0005`` and ``0006`` bodies, which are pinned and unchanged, call it with five. This
    is that call, and it is why the drop is the right shape rather than an addition."""
    job = _enqueue(fresh_db, "schedule_firing")
    assert job is not None
    [taken] = _login(fresh_db, FIRING_LOGIN, DEQUEUE_CONN, ("schedule_firing",))
    assert taken[0] == job and taken[3] is None


def test_only_a_watcher_poll_may_name_a_connection(
    tenants: psycopg.Connection, fresh_db: str
) -> None:
    """A connection on any other firing kind is refused by A169 as a secret already is, and by the
    table under it. ``oauth_refresh`` still **requires** one, which is the half of ``0028``'s check
    that this revision must not have loosened."""
    for kind, key in (("schedule_firing", SLOT), ("email_firing", "mail:1"), ("test_firing", "t")):
        with pytest.raises(errors.InvalidParameterValue):
            _as(
                fresh_db,
                M11_DEFINER,
                ENQUEUE_CONN,
                (TENANT, kind, TRIGGER, key, None, CONNECTION),
            )
    with admin(fresh_db) as conn:
        with pytest.raises(errors.CheckViolation):
            conn.execute(
                "INSERT INTO oaf.jobs (tenant_id, kind, trigger_id, firing_key, connection_id) "
                "VALUES (%s, 'schedule_firing', %s, 'slot', %s)",
                (TENANT, TRIGGER, CONNECTION),
            )
        conn.rollback()
        with pytest.raises(errors.CheckViolation):
            conn.execute(
                "INSERT INTO oaf.jobs (tenant_id, kind) VALUES (%s, 'oauth_refresh')", (TENANT,)
            )
        conn.rollback()


def test_each_dequeue_takes_only_its_own_kind_and_the_plain_dequeue_none(
    tenants: psycopg.Connection, fresh_db: str
) -> None:
    """A firing job handed out by ``oaf.dequeue_job()`` would carry a plain credential nothing
    accepts, and nothing would finish it; a sweeper's job taken by a trigger worker would be
    lost."""
    _enqueue(fresh_db, "schedule_firing")
    assert _take(fresh_db, "watcher_poll") is None
    assert _take(fresh_db, "test_firing") is None
    assert _login(fresh_db, "oaf_worker", "SELECT * FROM oaf.dequeue_job()", ()) == []
    plain = tenants.execute(
        "INSERT INTO oaf.jobs (tenant_id, kind) VALUES (%s, 'file_sweep') RETURNING id", (TENANT,)
    ).fetchone()
    assert plain is not None
    [(job_id, _, kind, _)] = _login(fresh_db, "oaf_worker", "SELECT * FROM oaf.dequeue_job()", ())
    assert (job_id, kind) == (plain[0], "file_sweep")
    assert _take(fresh_db, "schedule_firing") is not None


def test_dequeue_firing_job_refuses_any_other_kind(
    tenants: psycopg.Connection, fresh_db: str
) -> None:
    for kind in ("event", "file_sweep", "webhook_firing", "create_tenant_key"):
        with pytest.raises(psycopg.Error) as refused:
            _take(fresh_db, kind)
        assert refused.value.sqlstate == "22023", kind


# --- the finish -----------------------------------------------------------------------------------


def test_only_the_jobs_own_credential_finishes_it_and_the_finish_revokes_it(
    tenants: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    job = _enqueue(fresh_db, "schedule_firing")
    taken = _take(fresh_db, "schedule_firing")
    assert taken is not None
    own = taken[6]
    # Another firing job's credential of the same tenant, and a plain job of the tenant.
    _enqueue(fresh_db, "schedule_firing", "schedule:2026-11-17T12:05:00Z")
    sibling = _take(fresh_db, "schedule_firing")
    assert sibling is not None
    plain = "oafj_plain_" + uuid.uuid4().hex
    import hashlib

    tenants.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at) "
        "VALUES (%s, %s, 'job', now() + interval '15 minutes')",
        (hashlib.sha256(plain.encode()).hexdigest(), TENANT),
    )
    for other in (sibling[6], plain):
        with pytest.raises(errors.InsufficientPrivilege) as refused:
            _scoped(fresh_db, install, other, TENANT, FINISH, (job, True))
        assert "not a job this credential holds" in str(refused.value)
    # The job's own credential, presented for another tenant, names no live row.
    with pytest.raises(errors.InsufficientPrivilege):
        _scoped(fresh_db, install, own, OTHER, FINISH, (job, True))

    assert _scoped(fresh_db, install, own, TENANT, FINISH, (job, True)) == [("done",)]
    assert _credential_row(tenants, own)[6] is True  # revoked
    with pytest.raises(errors.InsufficientPrivilege):
        _scoped(fresh_db, install, own, TENANT, FINISH, (job, True))
    [(state,)] = tenants.execute("SELECT state FROM oaf.jobs WHERE id = %s", (job,)).fetchall()
    assert state == "done"


def test_a_failed_firing_job_waits_out_its_back_off(
    tenants: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    job = _enqueue(fresh_db, "schedule_firing")
    taken = _take(fresh_db, "schedule_firing")
    assert taken is not None
    assert _scoped(fresh_db, install, taken[6], TENANT, FINISH, (job, False)) == [("queued",)]
    assert _take(fresh_db, "schedule_firing") is None  # not before its back-off
    tenants.execute("UPDATE oaf.jobs SET not_before = now() - interval '1 second'")
    again = _take(fresh_db, "schedule_firing")
    assert again is not None and again[0] == job and again[5] == 2


def test_a_lapsed_lease_is_taken_again_and_the_earlier_credential_revoked(
    tenants: psycopg.Connection, fresh_db: str
) -> None:
    """One job never holds two live credentials: a worker that died holding it loses its
    credential the moment the job is handed out again."""
    job = _enqueue(fresh_db, "schedule_firing")
    first = _take(fresh_db, "schedule_firing")
    assert first is not None
    assert _take(fresh_db, "schedule_firing") is None  # its lease is live
    tenants.execute(
        "UPDATE oaf.jobs SET lease_until = now() - interval '10 seconds' WHERE id = %s", (job,)
    )
    second = _take(fresh_db, "schedule_firing")
    assert second is not None and second[0] == job and second[5] == 2
    assert second[6] != first[6]
    assert _credential_row(tenants, first[6])[6] is True
    assert _credential_row(tenants, second[6])[6] is False


# --- A95's firing key -----------------------------------------------------------------------------


def _plant_binding(conn: psycopg.Connection, *, with_key: bool) -> None:
    """The stand-in A97 in one of its two shapes: after oaf-triggers' 0005, and before it."""
    for statement in STANDIN_SOURCES:
        conn.execute(statement)  # type: ignore[arg-type]
    if with_key:
        return  # the harness's stand-in answers the key, as 0005 does
    conn.execute("DROP FUNCTION oaf.firing_binding(uuid)")
    conn.execute(
        "CREATE FUNCTION oaf.firing_binding(p_firing uuid) RETURNS TABLE (tenant_id uuid, "
        "trigger_id uuid, this_transaction boolean) "
        "LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$ "
        "SELECT f.tenant_id, f.trigger_id, "
        "COALESCE(f.state = 'pending' AND f.touched = pg_current_xact_id_if_assigned(), false) "
        "FROM t5_sources.firings f WHERE f.id = p_firing $$"
    )
    conn.execute("REVOKE EXECUTE ON FUNCTION oaf.firing_binding(uuid) FROM PUBLIC")
    conn.execute(f"ALTER FUNCTION oaf.firing_binding(uuid) OWNER TO {M11_DEFINER}")
    conn.execute("GRANT EXECUTE ON FUNCTION oaf.firing_binding(uuid) TO oaf_minting")


def _mint_webhook(database: str) -> tuple[uuid.UUID, str]:
    firing = uuid.uuid4()
    with admin(database) as conn:
        conn.autocommit = False
        conn.execute(
            "INSERT INTO t5_sources.firings (id, tenant_id, trigger_id) VALUES (%s, %s, %s)",
            (firing, TENANT, TRIGGER),
        )
        conn.execute(f'SET LOCAL ROLE "{M11_DEFINER}"')  # type: ignore[arg-type]
        row = conn.execute(
            "SELECT oaf.mint_bound_job_credential('webhook_firing', %s)", (firing,)
        ).fetchone()
        conn.commit()
    assert row is not None
    return firing, row[0]


def test_a_webhook_firings_scope_carries_the_key_a97_answers(
    tenants: psycopg.Connection, fresh_db: str
) -> None:
    """M01 amendment item 2: A95 writes the key A97 answers (the key M9 sees) into the scope, and
    M9 then refuses any other."""
    _plant_binding(tenants, with_key=True)
    firing, value = _mint_webhook(fresh_db)
    assert _credential_row(tenants, value)[5] == {
        "trigger_id": str(TRIGGER),
        "firing_key": f"delivery:{firing}",
    }


def test_no_firing_key_no_credential(tenants: psycopg.Connection, fresh_db: str) -> None:
    """Fail closed: against an A97 that answers no key (oaf-triggers before ``0005``) A95 mints
    nothing, rather than a credential that does not name its firing."""
    _plant_binding(tenants, with_key=False)
    with pytest.raises(psycopg.Error) as refused:
        _mint_webhook(fresh_db)
    assert refused.value.sqlstate == "42501"
    [(count,)] = tenants.execute("SELECT count(*) FROM oaf.credentials WHERE kind = 'job'")
    assert count == 0


def test_only_the_trigger_services_login_takes_or_finishes_a_firing_job(
    tenants: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """oaf-triggers#24: the body admits only ``oaf_triggers_worker`` as ``session_user``. The
    shared ``oaf_worker``, which four services log in as, can no longer take a firing job or
    finish one: it holds no ``EXECUTE`` since oaf/0027, and the body would refuse it if it did.
    That role ``SET`` by another session (the cluster administrator here, as the owner could)
    takes nothing and finishes nothing; nor does any other login."""
    job = _enqueue(fresh_db, "schedule_firing")
    for statement, params in ((DEQUEUE, ("schedule_firing",)), (FINISH, (job, True))):
        for login in ("oaf_worker", "oaf_app", "oaf_auth", "oaf_triggers_maintenance"):
            with pytest.raises(errors.InsufficientPrivilege) as refused:
                _login(fresh_db, login, statement, params)
            assert str(refused.value).startswith("permission denied"), login
        with pytest.raises(errors.InsufficientPrivilege) as refused:
            _as(fresh_db, FIRING_LOGIN, statement, params)
        assert "only the trigger worker" in str(refused.value)
    [(state,)] = tenants.execute("SELECT state FROM oaf.jobs WHERE id = %s", (job,)).fetchall()
    assert state == "queued"
    assert _take(fresh_db, "schedule_firing") is not None  # control: the firing login takes it


def test_the_shared_worker_login_is_refused_by_the_body_even_with_execute(
    tenants: psycopg.Connection, superuser: psycopg.Connection, fresh_db: str
) -> None:
    """The second wall: ``EXECUTE`` granted back to ``oaf_worker`` (the guard reports that; see
    ``test_maintenance_logins``) still takes no job, because the body names the trigger
    service's login alone."""
    job = _enqueue(fresh_db, "schedule_firing")
    superuser.execute("GRANT EXECUTE ON FUNCTION oaf.dequeue_firing_job(text) TO oaf_worker")
    try:
        with pytest.raises(errors.InsufficientPrivilege) as refused:
            _login(fresh_db, "oaf_worker", DEQUEUE, ("schedule_firing",))
        assert "only the trigger worker" in str(refused.value)
    finally:
        superuser.execute("REVOKE EXECUTE ON FUNCTION oaf.dequeue_firing_job(text) FROM oaf_worker")
    [(state,)] = tenants.execute("SELECT state FROM oaf.jobs WHERE id = %s", (job,)).fetchall()
    assert state == "queued"


@pytest.mark.parametrize("state", ["suspended", "deleted"])
def test_a_firing_job_of_a_tenant_no_longer_active_is_cancelled_not_handed_out(
    tenants: psycopg.Connection, fresh_db: str, state: str
) -> None:
    job = _enqueue(fresh_db, "schedule_firing")
    other = _enqueue(fresh_db, "schedule_firing", tenant=OTHER)
    tenants.execute("UPDATE oaf.tenant_links SET state = %s WHERE tenant_id = %s", (state, TENANT))
    taken = _take(fresh_db, "schedule_firing")
    assert taken is not None and taken[0] == other  # the active tenant's only
    assert _take(fresh_db, "schedule_firing") is None
    [(job_state,)] = tenants.execute("SELECT state FROM oaf.jobs WHERE id = %s", (job,)).fetchall()
    assert job_state == "cancelled"
    [(minted,)] = tenants.execute(
        "SELECT count(*) FROM oaf.credentials WHERE bound_source_id = %s", (job,)
    ).fetchall()
    assert minted == 0


def test_a_taken_job_of_a_suspended_tenant_is_cancelled_and_its_credential_revoked(
    tenants: psycopg.Connection, fresh_db: str
) -> None:
    """A worker holds a job when its tenant is suspended: the next dequeue cancels the job and
    revokes the credential it holds, so that worker can start nothing with it."""
    job = _enqueue(fresh_db, "schedule_firing")
    held = _take(fresh_db, "schedule_firing")
    assert held is not None and _credential_row(tenants, held[6])[6] is False
    tenants.execute(
        "UPDATE oaf.tenant_links SET state = 'suspended' WHERE tenant_id = %s", (TENANT,)
    )
    assert _take(fresh_db, "schedule_firing") is None
    [(state,)] = tenants.execute("SELECT state FROM oaf.jobs WHERE id = %s", (job,)).fetchall()
    assert state == "cancelled"
    assert _credential_row(tenants, held[6])[6] is True
