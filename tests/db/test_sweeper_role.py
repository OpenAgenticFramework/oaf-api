# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf_sweeper``, the scheduled-job login (oaf-api#24; owner decision D1 option A).

Its whole authority, both directions of each claim, and a planted over-grant for every kind of
privilege the guard is meant to refuse:

* it is a login with every other attribute off, a member of nothing, owning nothing, with
  ``CONNECT`` and no ``TEMP`` or ``CREATE``;
* the security-definer functions it can execute are **exactly** the allowlisted ones -- and a
  definer granted to it besides is found, by this test's catalogue read and by the guard;
* it holds **no** privilege on any table, view, column or sequence -- and a table, column,
  sequence or ``PUBLIC`` grant planted for it is reported by the guard;
* it logs in with the password file bootstrap wrote, and runs the idempotency sweep through the
  real schedule with nobody at the keyboard;
* two sweepers holding the same schedule never run one job at once;
* a session acting as another role is refused on the connections the runs take, even when the
  database was unreachable at startup, and on a pooled connection whose role changed.
"""

import asyncio
import socket
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import timedelta

import psycopg
import pytest
from oaf_kernel.db.engine import create_engine
from psycopg.conninfo import make_conninfo
from sqlalchemy import text
from sqlalchemy.engine import Connection, make_url
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.db.guard.check import check
from oaf_api.db.guard.manifest import CURRENT_PHASE, MANIFEST, SWEEPER
from oaf_api.scheduler import main
from oaf_api.scheduler.jobs import IDEMPOTENCY_SWEEP, idempotency_sweep
from oaf_api.scheduler.loop import LOCK_CLASS, Schedule, advisory_lock, lock_object, run_once

from .conftest import ADMIN_URL, Install

# The definers oaf_sweeper may execute today. A job added later adds its definers here and to the
# manifest pin in the same change, or this test fails.
# oaf-api#172 added the expired service-token sweep (m01_identity/0027).
ALLOWED_DEFINERS = {
    "oaf.sweep_internal_idempotency()",
    "oaf.sweep_expired_service_identities()",
}
SWEEP = "oaf.sweep_internal_idempotency()"
TENANT_TABLE = "oaf.oaf_internal_idempotency"
INSTALLATION_TABLE = "oaf.oaf_internal_idempotency_installation"
# Any definer on main that oaf_sweeper must not hold: M17's operator listing.
OTHER_DEFINER = "oaf.list_maintenance_records(text, integer, text)"
# The same signature as ``regprocedure`` prints it, which is how the catalogue read and the guard
# name it.
OTHER_DEFINER_SIG = "oaf.list_maintenance_records(text,integer,text)"
_SYSTEM = (
    "n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_toast%%'"
)


def _findings(conn: Connection) -> list[str]:
    try:
        return check(conn, MANIFEST, phase=CURRENT_PHASE)
    finally:
        conn.rollback()


def _assert_reported(findings: list[str], want: str) -> None:
    assert any(want in f for f in findings), f"{want!r} not in {findings}"


def _executable_definers(conn: psycopg.Connection) -> set[str]:
    return {
        r[0]
        for r in conn.execute(
            "SELECT p.oid::regprocedure::text FROM pg_proc p "
            f"JOIN pg_namespace n ON n.oid = p.pronamespace WHERE p.prosecdef AND {_SYSTEM} "
            "AND has_function_privilege(%s, p.oid, 'EXECUTE')",
            (SWEEPER,),
        ).fetchall()
    }


def _relation_privileges(conn: psycopg.Connection) -> set[str]:
    return {
        r[0]
        for r in conn.execute(
            "SELECT n.nspname || '.' || c.relname FROM pg_class c "
            f"JOIN pg_namespace n ON n.oid = c.relnamespace WHERE {_SYSTEM} "
            "AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND CASE WHEN c.relkind = 'S' "
            "THEN has_sequence_privilege(%(r)s, c.oid, 'USAGE,SELECT,UPDATE') "
            "ELSE has_table_privilege(%(r)s, c.oid, "
            "'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') "
            "OR has_any_column_privilege(%(r)s, c.oid, 'SELECT,INSERT,UPDATE,REFERENCES') END",
            {"r": SWEEPER},
        ).fetchall()
    }


@pytest.fixture
def search_path_set(superuser: psycopg.Connection) -> psycopg.Connection:
    """The superuser with ``search_path`` at ``pg_catalog``, so signatures print qualified exactly
    as the guard prints them."""
    superuser.execute("SET search_path TO pg_catalog")
    return superuser


# ------------------------------------------------------------------------------- attributes


def test_sweeper_is_a_login_with_nothing_else(superuser: psycopg.Connection, fresh_db: str) -> None:
    row = superuser.execute(
        "SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolreplication "
        "FROM pg_roles WHERE rolname = %s",
        (SWEEPER,),
    ).fetchone()
    assert row == (True, False, False, False, False, False)
    members = superuser.execute(
        "SELECT r.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid "
        "JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = %s",
        (SWEEPER,),
    ).fetchall()
    assert members == []
    owned = superuser.execute(
        "SELECT 1 FROM pg_class WHERE relowner = %(o)s::regrole UNION ALL "
        "SELECT 1 FROM pg_proc WHERE proowner = %(o)s::regrole UNION ALL "
        "SELECT 1 FROM pg_namespace WHERE nspowner = %(o)s::regrole",
        {"o": SWEEPER},
    ).fetchall()
    assert owned == []
    db_privs = superuser.execute(
        "SELECT has_database_privilege(%(r)s, %(d)s, 'CONNECT'), "
        "has_database_privilege(%(r)s, %(d)s, 'TEMP'), "
        "has_database_privilege(%(r)s, %(d)s, 'CREATE')",
        {"r": SWEEPER, "d": fresh_db},
    ).fetchone()
    assert db_privs == (True, False, False)
    schemas = {
        r[0]
        for r in superuser.execute(
            f"SELECT n.nspname FROM pg_namespace n WHERE {_SYSTEM} "
            "AND has_schema_privilege(%s, n.oid, 'USAGE')",
            (SWEEPER,),
        ).fetchall()
    }
    # ``public``'s USAGE is PUBLIC's and bootstrap takes it away; only the definer's schema stays.
    assert schemas == {"oaf"}


# ---------------------------------------------------------------------------------- definers


def test_sweeper_role_has_execute_on_listed_definers_only(
    search_path_set: psycopg.Connection,
) -> None:
    assert _executable_definers(search_path_set) == ALLOWED_DEFINERS


def test_a_definer_granted_to_the_sweeper_besides_is_found(
    search_path_set: psycopg.Connection, owner_conn: Connection
) -> None:
    """The planted over-grant: the catalogue read above sees it, and so does the guard."""
    assert _findings(owner_conn) == []  # the control: a clean install is clean
    search_path_set.execute(f"GRANT EXECUTE ON FUNCTION {OTHER_DEFINER} TO {SWEEPER}")
    assert _executable_definers(search_path_set) == ALLOWED_DEFINERS | {OTHER_DEFINER_SIG}
    _assert_reported(
        _findings(owner_conn),
        f"definer {OTHER_DEFINER_SIG}: executable by {SWEEPER} (not allowlisted)",
    )


# ------------------------------------------------------------------------------------ tables


def test_sweeper_holds_no_privilege_on_any_relation(superuser: psycopg.Connection) -> None:
    assert _relation_privileges(superuser) == set()


@pytest.mark.parametrize(
    ("grant", "reported"),
    [
        # A table the guard's application-role checks would admit: pinned, walled, FORCE.
        (f"GRANT SELECT ON {TENANT_TABLE} TO {SWEEPER}", f"relation {TENANT_TABLE}"),
        # A no-tenant table on the installation allowlist.
        (f"GRANT DELETE ON {INSTALLATION_TABLE} TO {SWEEPER}", f"relation {INSTALLATION_TABLE}"),
        # One column is still a privilege.
        (
            f"GRANT SELECT (created_at) ON {INSTALLATION_TABLE} TO {SWEEPER}",
            f"relation {INSTALLATION_TABLE}",
        ),
        # Through PUBLIC rather than by name.
        (
            "GRANT SELECT ON m17_setup.maintenance_records TO PUBLIC",
            "relation m17_setup.maintenance_records",
        ),
        # A sequence, planted so there is one to grant.
        (
            f"CREATE SEQUENCE oaf.t5_planted; GRANT USAGE ON SEQUENCE oaf.t5_planted TO {SWEEPER}",
            "sequence oaf.t5_planted",
        ),
    ],
    ids=["walled-table", "installation-table", "column", "via-public", "sequence"],
)
def test_a_table_privilege_planted_for_the_sweeper_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection, grant: str, reported: str
) -> None:
    assert not [f for f in _findings(owner_conn) if f.startswith(f"role {SWEEPER}")]
    for statement in grant.split("; "):
        superuser.execute(statement)  # type: ignore[arg-type]
    assert _relation_privileges(superuser) != set()
    _assert_reported(
        _findings(owner_conn), f"role {SWEEPER}: holds a privilege on {reported} (it may hold none)"
    )


# ---------------------------------------------------------------- the login, and the real job


@pytest.fixture
async def sweeper_engine(install: Install, fresh_db: str) -> AsyncIterator[AsyncEngine]:
    """``oaf_sweeper`` logging in with the password file bootstrap wrote for it."""
    assert (install.secrets_dir / f"{SWEEPER}.password").stat().st_mode & 0o777 == 0o400
    engine = create_engine(install.url(SWEEPER, fresh_db))
    yield engine
    await engine.dispose()


@pytest.fixture
def plant_old_rows(superuser: psycopg.Connection) -> Iterator[None]:
    """Two rows past 24 hours and one younger, in each idempotency table."""
    for age, key in ((25, "old-1"), (48, "old-2"), (1, "young")):
        superuser.execute(
            f"INSERT INTO {TENANT_TABLE} (tenant_id, service, operation, key, actor_id, "
            "request_hash, response_json, created_at) VALUES (gen_random_uuid(), 's', 'o', %s, "
            "'a', 'h', '{}', now() - make_interval(hours => %s))",
            (key, age),
        )
        superuser.execute(
            f"INSERT INTO {INSTALLATION_TABLE} (service, operation, key, request_hash, "
            "response_json, created_at) VALUES ('s', 'o', %s, 'h', '{}', "
            "now() - make_interval(hours => %s))",
            (key, age),
        )
    yield


async def test_the_sweeper_login_is_itself_and_cannot_read_what_it_sweeps(
    sweeper_engine: AsyncEngine,
) -> None:
    async with sweeper_engine.connect() as conn:
        assert (await conn.execute(text("SELECT current_user"))).scalar_one() == SWEEPER
        for table in (TENANT_TABLE, INSTALLATION_TABLE):
            with pytest.raises(ProgrammingError, match="permission denied"):
                await conn.execute(text(f"SELECT count(*) FROM {table}"))
            await conn.rollback()


async def test_idempotency_sweep_runs_without_a_person(
    sweeper_engine: AsyncEngine, superuser: psycopg.Connection, plant_old_rows: None
) -> None:
    """The real schedule, the real lock and the real login: four aged rows go, the young stay."""
    outcome = await run_once(idempotency_sweep(sweeper_engine), advisory_lock(sweeper_engine))
    assert outcome.name == IDEMPOTENCY_SWEEP
    assert outcome.error is None and outcome.count == 4
    for table in (TENANT_TABLE, INSTALLATION_TABLE):
        keys = {r[0] for r in superuser.execute(f"SELECT key FROM {table}").fetchall()}  # type: ignore[arg-type]
        assert keys == {"young"}, table


async def test_two_sweepers_never_run_one_job_twice(install: Install, fresh_db: str) -> None:
    """Two processes' engines, one job. While the first holds the lock the second skips; once the
    first has finished -- or failed -- the next run takes it."""
    first = create_engine(install.url(SWEEPER, fresh_db))
    second = create_engine(install.url(SWEEPER, fresh_db))
    inside = asyncio.Event()
    release = asyncio.Event()
    runs: list[str] = []

    def job(who: str, *, fail: bool = False) -> Schedule:
        async def run() -> int:
            runs.append(who)
            inside.set()
            await release.wait()
            if fail:
                raise RuntimeError("the job failed")
            return 1

        return Schedule("t5_one_job", timedelta(seconds=1), run)

    try:
        held = asyncio.create_task(run_once(job("first"), advisory_lock(first)))
        await asyncio.wait_for(inside.wait(), timeout=10)
        # Bounded: if the lock did not hold, the second run would wait on ``release`` for ever,
        # and a hang is not a failure anybody reads.
        skipped = await asyncio.wait_for(run_once(job("second"), advisory_lock(second)), 10)
        assert skipped.skipped and runs == ["first"]

        # A different job is not blocked by this one's lock.
        other = Schedule("t5_other_job", timedelta(seconds=1), _one)
        assert (await run_once(other, advisory_lock(second))).count == 1

        release.set()
        assert (await held).count == 1
        # The lock went with the first run's transaction: the second now runs it.
        assert (await run_once(job("second"), advisory_lock(second))).count == 1
        assert runs == ["first", "second"]

        # A run that fails frees the lock as surely as one that finishes.
        release.clear()
        inside.clear()
        failing = asyncio.create_task(run_once(job("first", fail=True), advisory_lock(first)))
        await asyncio.wait_for(inside.wait(), timeout=10)
        release.set()
        assert (await failing).error == "RuntimeError"
        assert (await run_once(job("second"), advisory_lock(second))).count == 1
    finally:
        release.set()
        await first.dispose()
        await second.dispose()


def _lock_holder(superuser: psycopg.Connection, name: str) -> int | None:
    row = superuser.execute(
        "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted AND objsubid = 2 "
        "AND classid = %s::int4::oid AND objid = %s::int4::oid",
        (LOCK_CLASS, lock_object(name)),
    ).fetchone()
    return None if row is None else int(row[0])


async def test_a_run_whose_lock_connection_is_lost_is_cancelled(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """The lock's backend is terminated mid-run (what ``idle_in_transaction_session_timeout`` or a
    network cut does): the lock is free for the next process at once, so this run's job must not
    go on. It is cancelled, the run fails as LockLost, and a second process then runs the job."""
    first = create_engine(install.url(SWEEPER, fresh_db))
    second = create_engine(install.url(SWEEPER, fresh_db))
    inside = asyncio.Event()
    cancelled = asyncio.Event()

    async def stuck() -> int:
        inside.set()
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            cancelled.set()
            raise
        return 1  # pragma: no cover

    try:
        run = asyncio.create_task(
            run_once(
                Schedule("t5_lost_job", timedelta(seconds=1), stuck),
                advisory_lock(first),
                probe_every=timedelta(milliseconds=100),
            )
        )
        await asyncio.wait_for(inside.wait(), timeout=10)
        pid = _lock_holder(superuser, "t5_lost_job")
        assert pid is not None  # the control: the lock is really held, by one backend
        superuser.execute("SELECT pg_terminate_backend(%s)", (pid,))
        outcome = await asyncio.wait_for(run, timeout=10)
        assert outcome.error == "LockLost"
        assert cancelled.is_set()
        follow = Schedule("t5_lost_job", timedelta(seconds=1), _one)
        assert (await run_once(follow, advisory_lock(second))).count == 1
    finally:
        await first.dispose()
        await second.dispose()


async def test_the_probe_keeps_a_long_runs_lock_connection_alive(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """With ``idle_in_transaction_session_timeout`` at 1 s, a job running 2.5 s keeps its lock:
    the probe is a statement on the lock's connection, so it is never idle that long."""
    superuser.execute(f"ALTER DATABASE {fresh_db} SET idle_in_transaction_session_timeout = '1s'")
    engine = create_engine(install.url(SWEEPER, fresh_db))

    async def slow() -> int:
        await asyncio.sleep(2.5)
        return 1

    try:
        outcome = await asyncio.wait_for(
            run_once(
                Schedule("t5_slow_job", timedelta(seconds=1), slow),
                advisory_lock(engine),
                probe_every=timedelta(milliseconds=300),
            ),
            timeout=10,
        )
        assert outcome.error is None and outcome.count == 1
    finally:
        await engine.dispose()


async def _one() -> int:
    return 1


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


def _forward_to(
    host: str, port: int
) -> Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        up_reader, up_writer = await asyncio.open_connection(host, port)
        await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))

    return handle


async def test_the_session_role_is_checked_on_the_runs_connections_after_an_outage(
    install: Install, fresh_db: str
) -> None:
    """``oaf-sweeper`` starts while the database is unreachable, so the startup check cannot look.
    The database then comes back with a session acting as another role (here another login, as
    ``-c role=…`` would make it): the run's own connection is refused and the job never starts.
    The same path with the sweeper's own login runs it, so the refusal is the role and nothing
    else."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    real = make_url(ADMIN_URL)

    def via_port(role: str) -> str:
        return make_conninfo(install.url(role, fresh_db), host="127.0.0.1", port=str(port))

    runs: list[int] = []

    async def job() -> int:
        runs.append(1)
        return 1

    schedule = Schedule("t24_after_outage", timedelta(seconds=1), job)
    wrong = via_port("oaf_app")
    main.check_session(wrong)  # unreachable: logged, not refused
    engine = main.session_engine(wrong)
    own = main.session_engine(via_port(SWEEPER))
    try:
        down = await run_once(schedule, advisory_lock(engine))
        assert down.error == "OperationalError" and runs == []

        server = await asyncio.start_server(
            _forward_to(real.host or "127.0.0.1", real.port or 5432), "127.0.0.1", port
        )
        try:
            refused = await run_once(schedule, advisory_lock(engine))
            assert refused.error == "WrongLogin" and runs == []
            # And again on the next run: the refused connection was not kept in the pool.
            assert (await run_once(schedule, advisory_lock(engine))).error == "WrongLogin"
            assert runs == []

            assert (await run_once(schedule, advisory_lock(own))).count == 1
            assert runs == [1]
        finally:
            await engine.dispose()
            await own.dispose()
            server.close()
    finally:
        await engine.dispose()
        await own.dispose()


async def test_a_pooled_connection_whose_role_changed_is_refused_on_reuse(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """A connection checked when it was opened, then made to act as another role while pooled,
    is checked again when a run takes it: the run fails as WrongLogin without starting its job,
    the connection is dropped, and the next run, on a new connection, runs the job."""
    runs: list[int] = []

    async def job() -> int:
        runs.append(1)
        return 1

    schedule = Schedule("t24_reused", timedelta(seconds=1), job)
    superuser.execute(f"GRANT oaf_app TO {SWEEPER} WITH INHERIT FALSE, SET TRUE")
    engine = main.session_engine(install.url(SWEEPER, fresh_db))
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SET ROLE oaf_app"))
            await conn.commit()  # a committed SET ROLE outlives the pool's reset

        refused = await run_once(schedule, advisory_lock(engine))
        assert refused.error == "WrongLogin" and runs == []
        assert (await run_once(schedule, advisory_lock(engine))).count == 1
        assert runs == [1]
    finally:
        await engine.dispose()
        superuser.execute(f"REVOKE oaf_app FROM {SWEEPER}")
