# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's phase 3 schema and definers at the database (oaf-api#39, phase 3 Task 1a).

What is measured here, as the roles that really reach each object:

* the ``job`` credential reads ``connections``, ``oauth_apps`` and ``outbox`` and **no other** M5
  table (section 1, the ruling of 2026-10-29), with a ``session`` beside it as the control that the
  rows are there to see;
* A39 ``m05_tools.consume_oauth_flow`` is single use, answers one error for an unknown, expired or
  consumed state, and returns no tenant id; A96 ``oaf.oauth_flow_binding`` lets A95 mint only for a
  flow consumed in the current transaction;
* A82 ``oaf.enqueue_due_oauth_refreshes`` queues one job per OAuth connection expiring within 10
  minutes and none at 11, one live job per connection, and A19 the same for one connection;
* the installation tables are read by the API login and written by no role but the migrate
  login, and M5's outbox reader holds nothing but ``SELECT`` on that one table;
* the seeded connection kind is the shipped catalogue's, a tool schema version is never rewritten,
  and a package's tools are named under its publisher.
"""

import hashlib
import json
import threading
import time
import uuid
from collections.abc import Iterator
from importlib import resources
from typing import Any

import psycopg
import pytest
from psycopg import errors
from sqlalchemy.engine import Connection

from oaf_api.db.guard.check import check
from oaf_api.db.guard.manifest import CURRENT_PHASE, M05_OAUTH, MAINT, MANIFEST, OWNER, ROLES
from tests.dbsupport import plant_claimed_purge
from tests.purge_rows import seed_m05

from .conftest import Install, admin

TENANT = uuid.UUID(int=0x39A)
OTHER = uuid.UUID(int=0x39B)
SUSPENDED = uuid.UUID(int=0x39C)
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"

SCHEMA = "m05_tools"
JOB_TABLES = frozenset({"connections", "oauth_apps", "outbox"})
NO_JOB_TABLES = frozenset(
    {
        "tenant_packages",
        "tenant_tool_versions",
        "mcp_servers",
        "mcp_snapshots",
        "oauth_flows",
        # oaf-api#66.
        "openapi_imports",
        "openapi_snapshots",
        # OpenAgenticFramework#598.
        "api_catalogue_settings",
        "catalogue_import_claims",
        # OpenAgenticFramework#671.
        "connection_assignments",
    }
)
INSTALLATION_TABLES = frozenset(
    {
        "connection_kinds",
        "installation_packages",
        "installation_tool_versions",
        "approved_publishers",
        "trust_roots",
        "revocation_lists",
        "api_catalogue",
        # OpenAgenticFramework#33: written by oaf-release-record as the migrate login alone.
        "installation_release_generations",
    }
)
READER = "m05_tools_outbox_reader"
EVENT_JOBS = "m05_tools_event_jobs"
CONSUME = (
    "SELECT flow_id, connection_id, oauth_app_id, pkce_verifier_id, token_endpoint, "
    "redirect_after, credential FROM m05_tools.consume_oauth_flow(%s)"
)


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@pytest.fixture
def tenants(superuser: psycopg.Connection) -> psycopg.Connection:
    for tenant, state in ((TENANT, "active"), (OTHER, "active"), (SUSPENDED, "suspended")):
        superuser.execute(
            "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, %s)", (tenant, state)
        )
    return superuser


def _tables(conn: psycopg.Connection, *, with_tenant: bool) -> set[str]:
    rows = conn.execute(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = %s AND c.relkind IN ('r', 'p') AND c.relname <> 'alembic_version' "
        "AND EXISTS (SELECT 1 FROM pg_attribute a "
        "WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped) = %s",
        (SCHEMA, with_tenant),
    ).fetchall()
    return {r[0] for r in rows}


def _login(install: Install, database: str, role: str) -> psycopg.Connection:
    return psycopg.connect(install.url(role, database))


# --- the job credential ---------------------------------------------------------------------------


def test_job_credential_admitted_only_on_listed_tables(tenants: psycopg.Connection) -> None:
    """Every tenant table, read through its wall alone: a throwaway role that holds ``SELECT`` on
    all of them, so what decides is the policy and not a grant."""
    conn = tenants
    # Every tenant table of the schema is one of the two lists, so a table added later is decided
    # here rather than admitting a job by default.
    assert _tables(conn, with_tenant=True) == JOB_TABLES | NO_JOB_TABLES
    seed_m05(conn, TENANT)
    seed_m05(conn, OTHER)
    job, session = _hash("t5-m05-job"), _hash("t5-m05-session")
    for value, kind in ((job, "job"), (session, "session")):
        conn.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
            "VALUES (%s, %s, %s, %s, now() + interval '15 minutes')",
            (value, TENANT, kind, None if kind == "job" else uuid.uuid4()),
        )
    reader = f"t5_m05_reader_{uuid.uuid4().hex[:8]}"
    conn.execute(f"CREATE ROLE {reader} NOLOGIN NOBYPASSRLS")
    conn.execute(f"GRANT USAGE ON SCHEMA {SCHEMA}, oaf TO {reader}")
    conn.execute(f"GRANT SELECT ON ALL TABLES IN SCHEMA {SCHEMA} TO {reader}")
    conn.execute(
        f"GRANT EXECUTE ON FUNCTION oaf.current_tenant(), oaf.current_credential_kind() TO {reader}"
    )

    def visible(credential: str) -> dict[str, int]:
        out: dict[str, int] = {}
        conn.autocommit = False
        try:
            with conn.transaction():
                conn.execute(f"SET LOCAL ROLE {reader}")
                conn.execute(SCOPE, (credential, str(TENANT)))
                for table in sorted(JOB_TABLES | NO_JOB_TABLES):
                    row = conn.execute(f"SELECT count(*) FROM {SCHEMA}.{table}").fetchone()  # noqa: S608
                    assert row is not None
                    out[table] = int(row[0])
        finally:
            conn.autocommit = True
        return out

    # The control: a session of the tenant sees its own rows in every table, and only its own.
    assert all(n >= 1 for n in visible(session).values()), visible(session)
    seen = visible(job)
    assert {t for t, n in seen.items() if n > 0} == JOB_TABLES, seen
    # And only the tenant's own: one connection, one app, one event each (OTHER's are not seen).
    assert {t: seen[t] for t in JOB_TABLES} == dict.fromkeys(JOB_TABLES, 1)


# --- A39 and A96 ----------------------------------------------------------------------------------


def _plant_flow(conn: psycopg.Connection, state: str, *, age: str = "1 minute") -> uuid.UUID:
    """A flow started ``age`` ago, with the 10 minutes the table allows it."""
    ids = seed_m05(conn, TENANT)
    flow = uuid.uuid4()
    conn.execute(
        "INSERT INTO m05_tools.oauth_flows (id, tenant_id, state_hash, connection_id, "
        "oauth_app_id, pkce_verifier_id, token_endpoint, redirect_after, started_by, created_at, "
        "expires_at) VALUES (%s, %s, %s, %s, %s, %s, "
        "'https://github.com/login/oauth/access_token', '/connections/done', 'usr_x', "
        f"now() - interval '{age}', now() - interval '{age}' + interval '10 minutes')",
        (flow, TENANT, _hash(state), ids["connection"], ids["app"], uuid.uuid4()),
    )
    return flow


def test_consume_oauth_flow_single_use_and_returns_no_tenant_id(
    tenants: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    state = "t5-state-" + uuid.uuid4().hex
    flow = _plant_flow(tenants, state)
    expired = "t5-expired-" + uuid.uuid4().hex
    _plant_flow(tenants, expired, age="15 minutes")

    with _login(install, fresh_db, "oaf_app") as app:
        cur = app.execute(CONSUME, (state,))
        columns = [d.name for d in cur.description or ()]
        [row] = cur.fetchall()
        app.commit()
    # Nothing in the answer names the tenant: no column, and no value but the bearer's own format.
    assert "tenant_id" not in columns
    answer = dict(zip(columns, row, strict=True))
    assert answer["flow_id"] == flow
    assert answer["token_endpoint"] == "https://github.com/login/oauth/access_token"
    assert answer["redirect_after"] == "/connections/done"
    assert all(v != TENANT for k, v in answer.items() if k != "credential")
    credential = tenants.execute(
        "SELECT kind, bound_source_kind, bound_source_id, bound_scope, tenant_id, "
        "expires_at <= now() + interval '10 minutes' FROM oaf.credentials WHERE hash = %s",
        (_hash(answer["credential"]),),
    ).fetchone()
    assert credential is not None
    assert credential[:3] == ("job", "oauth_flow", flow)
    assert set(credential[3]) == {"client_secret_id", "connection_secret_id"}
    assert credential[4] == TENANT and credential[5] is True
    consumed = tenants.execute(
        "SELECT consumed_at IS NOT NULL FROM m05_tools.oauth_flows WHERE id = %s", (flow,)
    ).fetchone()
    assert consumed == (True,)

    # A replay, an unknown state and an expired flow: the same refusal, and nothing minted.
    minted = tenants.execute("SELECT count(*) FROM oaf.credentials WHERE kind = 'job'").fetchone()
    for refused in (state, "t5-unknown-" + uuid.uuid4().hex, expired, "short"):
        with _login(install, fresh_db, "oaf_app") as app:
            with pytest.raises(errors.InsufficientPrivilege, match="the state is not valid"):
                app.execute(CONSUME, (refused,))
    again = tenants.execute("SELECT count(*) FROM oaf.credentials WHERE kind = 'job'").fetchone()
    assert again == minted


def test_an_oauth_flow_lives_ten_minutes_at_most(tenants: psycopg.Connection) -> None:
    """The table refuses a flow given longer (R28), whatever the service asks for."""
    ids = seed_m05(tenants, TENANT)
    with pytest.raises(errors.CheckViolation):
        tenants.execute(
            "INSERT INTO m05_tools.oauth_flows (tenant_id, state_hash, connection_id, "
            "oauth_app_id, pkce_verifier_id, token_endpoint, redirect_after, started_by, "
            "expires_at) VALUES (%s, %s, %s, %s, %s, 'https://example.test/token', '/', "
            "'usr_x', now() + interval '10 minutes 1 second')",
            (
                TENANT,
                _hash("t5-long-" + uuid.uuid4().hex),
                ids["connection"],
                ids["app"],
                uuid.uuid4(),
            ),
        )


def test_a_state_older_than_ten_minutes_is_refused_inside_a_long_transaction(
    tenants: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """The flow expires two seconds from now. The callback's transaction starts before that and
    asks after it: under ``now()`` (the transaction's start) it would still bind; under the wall
    clock it is refused, and nothing is consumed or minted."""
    state = "t5-state-" + uuid.uuid4().hex
    flow = _plant_flow(tenants, state, age="9 minutes 58 seconds")
    minted = tenants.execute("SELECT count(*) FROM oaf.credentials WHERE kind = 'job'").fetchone()
    with _login(install, fresh_db, "oaf_app") as app:
        [(started,)] = app.execute("SELECT now()").fetchall()
        app.execute("SELECT pg_sleep(3)")
        with pytest.raises(errors.InsufficientPrivilege, match="the state is not valid"):
            app.execute(CONSUME, (state,))
    expires = tenants.execute(
        "SELECT expires_at FROM m05_tools.oauth_flows WHERE id = %s", (flow,)
    ).fetchone()
    assert expires is not None and started < expires[0], (
        "the control: the transaction began in time"
    )
    row = tenants.execute(
        "SELECT consumed_at FROM m05_tools.oauth_flows WHERE id = %s", (flow,)
    ).fetchone()
    assert row == (None,)
    again = tenants.execute("SELECT count(*) FROM oaf.credentials WHERE kind = 'job'").fetchone()
    assert again == minted


def test_a_flow_that_lapses_while_its_row_is_locked_is_refused(
    tenants: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """The callback reads the row before it waits for its lock, and a row unchanged while locked
    is not read again: so the expiry is checked once more under the lock. Here the flow expires
    three seconds from now, another transaction holds the row past that, and the callback that
    was waiting on it is refused when it gets the lock."""
    state = "t5-state-" + uuid.uuid4().hex
    flow = _plant_flow(tenants, state, age="9 minutes 57 seconds")
    outcome: dict[str, str] = {}

    def callback() -> None:
        with _login(install, fresh_db, "oaf_app") as app:
            try:
                app.execute(CONSUME, (state,))
                outcome["answer"] = "consumed"
            except errors.InsufficientPrivilege as refused:
                outcome["answer"] = str(refused)

    with admin(fresh_db) as holder:
        holder.autocommit = False
        holder.execute("SELECT 1 FROM m05_tools.oauth_flows WHERE id = %s FOR UPDATE", (flow,))
        caller = threading.Thread(target=callback)
        caller.start()
        # The control: the callback really is waiting on this lock, before the flow expired.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            [(waiting,)] = tenants.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = %s "
                "AND usename = 'oaf_app' AND wait_event_type = 'Lock'",
                (fresh_db,),
            ).fetchall()
            if waiting:
                break
            time.sleep(0.1)
        assert waiting == 1, "the callback never waited on the lock, so this proves nothing"
        [(live,)] = tenants.execute(
            "SELECT expires_at > clock_timestamp() FROM m05_tools.oauth_flows WHERE id = %s",
            (flow,),
        ).fetchall()
        assert live is True
        time.sleep(4)
        holder.rollback()
    caller.join(15)
    assert "the state is not valid" in outcome.get("answer", ""), outcome
    row = tenants.execute(
        "SELECT consumed_at FROM m05_tools.oauth_flows WHERE id = %s", (flow,)
    ).fetchone()
    assert row == (None,)


def test_consume_oauth_flow_is_the_api_logins_alone(
    tenants: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    state = "t5-state-" + uuid.uuid4().hex
    _plant_flow(tenants, state)
    for role in sorted(set(install.passwords) - {"oaf_app", OWNER, MAINT}):
        with _login(install, fresh_db, role) as conn:
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(CONSUME, (state,))


def _in_transaction(
    conn: psycopg.Connection, steps: list[tuple[str | None, str, tuple[Any, ...]]]
) -> list[Any]:
    """One transaction as the administrator; a step that names a role runs as it."""
    out: list[Any] = []
    conn.autocommit = False
    try:
        with conn.transaction():
            for role, statement, params in steps:
                conn.execute("RESET ROLE")
                if role is not None:
                    conn.execute(f'SET LOCAL ROLE "{role}"')
                cur = conn.execute(statement, params)
                out.append(cur.fetchall() if cur.description else [])
    finally:
        conn.autocommit = True
    return out


BINDING = "SELECT this_transaction FROM oaf.oauth_flow_binding(%s)"
MINT = "SELECT oaf.mint_bound_job_credential('oauth_flow', %s)"
CONSUME_HERE = (
    "UPDATE m05_tools.oauth_flows SET consumed_at = now(), consumed_xact = pg_current_xact_id() "
    "WHERE id = %s"
)


def test_oauth_flow_binding_refuses_flow_not_consumed_in_this_transaction(
    tenants: psycopg.Connection,
) -> None:
    conn = tenants
    flow = _plant_flow(conn, "t5-state-" + uuid.uuid4().hex)
    # Not consumed at all: the binding answers false, and A95 mints nothing.
    [[(bound,)]] = _in_transaction(conn, [("oaf_minting", BINDING, (flow,))])
    assert bound is False
    with pytest.raises(errors.InsufficientPrivilege, match="not bound in this transaction"):
        _in_transaction(conn, [(M05_OAUTH, MINT, (flow,))])
    # The positive control: consumed in this transaction, it binds and A95 mints.
    _, [(bound,)], [(bearer,)] = _in_transaction(
        conn,
        [
            (None, CONSUME_HERE, (flow,)),
            ("oaf_minting", BINDING, (flow,)),
            (M05_OAUTH, MINT, (flow,)),
        ],
    )
    assert bound is True and bearer.startswith("oafj_")
    # Consumed by an earlier, committed transaction: refused again.
    [[(bound,)]] = _in_transaction(conn, [("oaf_minting", BINDING, (flow,))])
    assert bound is False
    with pytest.raises(errors.InsufficientPrivilege, match="not bound in this transaction"):
        _in_transaction(conn, [(M05_OAUTH, MINT, (flow,))])


def test_oauth_flow_binding_is_the_minting_roles_alone(
    tenants: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    flow = _plant_flow(tenants, "t5-state-" + uuid.uuid4().hex)
    holders = {
        r[0]
        for r in tenants.execute(
            "SELECT r.rolname FROM pg_roles r WHERE NOT r.rolsuper AND has_function_privilege("
            "r.rolname, 'oaf.oauth_flow_binding(uuid)', 'EXECUTE')"
        ).fetchall()
    }
    # Its owner and the minting role, and oaf_maint through its membership of every owner.
    assert holders == {"oaf_minting", M05_OAUTH, MAINT}
    for role in sorted(set(install.passwords) - {MAINT}):
        with _login(install, fresh_db, role) as conn:
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(BINDING, (flow,))


# --- A19 and A82 ----------------------------------------------------------------------------------


def _oauth_connection(
    conn: psycopg.Connection,
    tenant: uuid.UUID,
    expires_in: str | None,
    *,
    status: str = "ok",
    oauth: bool = True,
) -> uuid.UUID:
    connection = uuid.uuid4()
    conn.execute(
        "INSERT INTO m05_tools.connections (id, tenant_id, name, kind, secret_id, oauth_app, "
        "oauth_app_id, status, oauth_token_expires_at, created_by) VALUES (%s, %s, 'c', %s, %s, "
        "%s, %s, %s, "
        f"{'NULL' if expires_in is None else f'now() + interval {expires_in!r}'}, 'usr_x')",
        (
            connection,
            tenant,
            "gmail" if oauth else "github_token",
            uuid.uuid4(),
            "tenant" if oauth else None,
            # oaf-api#43: a tenant app is recorded by id too.
            uuid.uuid4() if oauth else None,
            status,
        ),
    )
    return connection


def _refresh_jobs(conn: psycopg.Connection) -> list[tuple[Any, ...]]:
    return [
        tuple(r)
        for r in conn.execute(
            "SELECT tenant_id, connection_id, state FROM oaf.jobs WHERE kind = 'oauth_refresh' "
            "ORDER BY created_at"
        ).fetchall()
    ]


def test_due_oauth_refreshes_enqueue_one_job_per_expiring_connection(
    tenants: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    conn = tenants
    due = _oauth_connection(conn, TENANT, "9 minutes")
    lapsed = _oauth_connection(conn, OTHER, "-5 minutes")
    _oauth_connection(conn, TENANT, "11 minutes")
    _oauth_connection(conn, TENANT, "9 minutes", status="needs_attention")
    _oauth_connection(conn, TENANT, None, oauth=False)
    _oauth_connection(conn, SUSPENDED, "9 minutes")

    with _login(install, fresh_db, "oaf_worker") as worker:
        [(queued,)] = worker.execute("SELECT oaf.enqueue_due_oauth_refreshes()").fetchall()
        worker.commit()
    assert queued == 2
    assert sorted(_refresh_jobs(conn)) == sorted(
        [(TENANT, due, "queued"), (OTHER, lapsed, "queued")]
    )
    # Run again, or beside a refresh-on-use: still one live job per connection.
    with _login(install, fresh_db, "oaf_worker") as worker:
        [(queued,)] = worker.execute("SELECT oaf.enqueue_due_oauth_refreshes()").fetchall()
        [(again,)] = worker.execute("SELECT oaf.enqueue_oauth_refresh(%s)", (due,)).fetchall()
        worker.commit()
    assert (queued, again) == (0, False)
    assert len(_refresh_jobs(conn)) == 2
    # Once that job has finished, the next expiry queues the next refresh.
    conn.execute("UPDATE oaf.jobs SET state = 'done' WHERE connection_id = %s", (due,))
    with _login(install, fresh_db, "oaf_worker") as worker:
        [(queued,)] = worker.execute("SELECT oaf.enqueue_due_oauth_refreshes()").fetchall()
        worker.commit()
    assert queued == 1


def test_enqueue_oauth_refresh_takes_one_oauth_connection_of_an_active_tenant(
    tenants: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    conn = tenants
    later = _oauth_connection(conn, TENANT, "2 hours")
    key = _oauth_connection(conn, TENANT, None, oauth=False)
    suspended = _oauth_connection(conn, SUSPENDED, "1 minute")
    with _login(install, fresh_db, "oaf_worker") as worker:
        [(queued,)] = worker.execute("SELECT oaf.enqueue_oauth_refresh(%s)", (later,)).fetchall()
        worker.commit()
    assert queued is True
    assert _refresh_jobs(conn) == [(TENANT, later, "queued")]
    for refused in (key, suspended, uuid.uuid4()):
        with _login(install, fresh_db, "oaf_worker") as worker:
            with pytest.raises(errors.NoDataFound):
                worker.execute("SELECT oaf.enqueue_oauth_refresh(%s)", (refused,))
    # The worker login and the API login call A19 and A82: the API's refresh loop runs beside
    # the vault (oaf-api#43), and since oaf-api#554 its internal listener queues one connection's
    # refresh on use (``request_token_refresh``) under the same rules, A19's refusals included.
    # No other login calls either.
    for role in sorted(set(install.passwords) - {"oaf_worker", OWNER, MAINT}):
        with _login(install, fresh_db, role) as other:
            if role == "oaf_app":
                other.execute("SELECT oaf.enqueue_due_oauth_refreshes()")
                with pytest.raises(errors.NoDataFound):
                    other.execute("SELECT oaf.enqueue_oauth_refresh(%s)", (refused,))
                continue
            with pytest.raises(errors.InsufficientPrivilege):
                other.execute("SELECT oaf.enqueue_oauth_refresh(%s)", (refused,))
            other.rollback()
            with pytest.raises(errors.InsufficientPrivilege):
                other.execute("SELECT oaf.enqueue_due_oauth_refreshes()")


# --- installation scope and the outbox reader -----------------------------------------------------


def test_installation_tables_writable_only_by_operator_path(
    superuser: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    conn = superuser
    assert _tables(conn, with_tenant=False) == INSTALLATION_TABLES
    # No role of the roster but the migrate login (and the operator's, through it) may write one.
    roles = sorted({r.name for r in ROLES} - {OWNER, MAINT})
    writers = conn.execute(
        "SELECT r.rolname, t, p FROM pg_roles r, unnest(%s::text[]) t, "
        "unnest(ARRAY['INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) p "
        "WHERE r.rolname = ANY(%s) AND has_table_privilege(r.rolname, 'm05_tools.' || t, p)",
        (sorted(INSTALLATION_TABLES), roles),
    ).fetchall()
    assert writers == []
    # The API login reads them; asked to write one, it is refused by the database.
    with _login(install, fresh_db, "oaf_app") as app:
        for table in sorted(INSTALLATION_TABLES):
            app.execute(f"SELECT count(*) FROM {SCHEMA}.{table}")  # noqa: S608
        with pytest.raises(errors.InsufficientPrivilege):
            app.execute(
                "INSERT INTO m05_tools.trust_roots (fingerprint, name, pinned_by) "
                "VALUES (%s, 'mine', 'usr_x')",
                ("sha256:" + "a" * 64,),
            )
    # No column-level write either.
    column_writers = conn.execute(
        "SELECT c.relname, a.attname, x.privilege_type, pg_get_userbyid(x.grantee) "
        "FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid "
        "JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(a.attacl) x "
        "WHERE n.nspname = %s AND c.relname = ANY(%s) AND x.privilege_type <> 'SELECT'",
        (SCHEMA, sorted(INSTALLATION_TABLES)),
    ).fetchall()
    assert column_writers == []


def _grants_of(conn: psycopg.Connection, role: str) -> set[tuple[str, str, str | None]]:
    """Every table and column privilege ``role`` holds, anywhere in the database."""
    tables = conn.execute(
        "SELECT c.oid::regclass::text, x.privilege_type FROM pg_class c, aclexplode(c.relacl) x "
        "WHERE x.grantee = %s::regrole",
        (role,),
    ).fetchall()
    columns = conn.execute(
        "SELECT a.attrelid::regclass::text, x.privilege_type, a.attname FROM pg_attribute a, "
        "aclexplode(a.attacl) x WHERE x.grantee = %s::regrole",
        (role,),
    ).fetchall()
    return {(t, p, None) for t, p in tables} | {(t, p, c) for t, p, c in columns}


def test_m05_outbox_reader_has_no_grant_outside_its_table(superuser: psycopg.Connection) -> None:
    # The columns the reader's body names, and no grant on the whole table (oaf-api#145).
    assert _grants_of(superuser, READER) == {
        ("m05_tools.outbox", "SELECT", c) for c in ("seq", "id", "type", "payload", "xact")
    }
    assert _grants_of(superuser, EVENT_JOBS) == {
        ("m05_tools.outbox", "SELECT", "id"),
        ("m05_tools.outbox", "SELECT", "tenant_id"),
    }
    # And no application role reads the outbox at all (R38): only through A76. The API login
    # writes an event's five columns in the change's own transaction (oaf-api#42), and nothing
    # more.
    assert not any(t == "m05_tools.outbox" for t, _, _ in _grants_of(superuser, "oaf_worker"))
    assert {g for g in _grants_of(superuser, "oaf_app") if g[0] == "m05_tools.outbox"} == {
        ("m05_tools.outbox", "INSERT", c)
        for c in ("tenant_id", "type", "actor_kind", "actor_id", "payload")
    }


def test_m05_event_readers_answer_ids_and_queue_through_a92(
    tenants: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    seed_m05(tenants, TENANT)
    [(event,)] = tenants.execute("SELECT id FROM m05_tools.outbox").fetchall()
    with _login(install, fresh_db, "oaf_worker") as worker:
        rows = worker.execute("SELECT * FROM m05_tools.read_outbox(0, 10)").fetchall()
        [(job,)] = worker.execute(
            "SELECT m05_tools.enqueue_event_job(%s, 'm13')", (event,)
        ).fetchall()
        worker.commit()
    assert [(r[1], r[2]) for r in rows] == [(event, "tools.connection.created")]
    queued = tenants.execute(
        "SELECT tenant_id, kind, consumer, event_id FROM oaf.jobs WHERE id = %s", (job,)
    ).fetchone()
    assert queued == (TENANT, "event", "m13", event)


# --- the seed, immutability and the namespace -----------------------------------------------------


def test_seeded_connection_kinds_are_the_shipped_catalogue(superuser: psycopg.Connection) -> None:
    shipped = json.loads(resources.files("oaf_api.m05_tools").joinpath("kinds.json").read_text())[
        "kinds"
    ]
    rows = superuser.execute(
        "SELECT kind, auth_method, delivery, mintable, can_enter_box, secret_hosts, definition "
        "FROM m05_tools.connection_kinds ORDER BY kind"
    ).fetchall()
    assert [r[6] for r in rows] == sorted(shipped, key=lambda k: k["kind"])
    for kind, auth, delivery, mintable, enters, hosts, definition in rows:
        assert (kind, auth, delivery, mintable, enters, list(hosts)) == (
            definition["kind"],
            definition["auth_method"],
            definition["delivery"],
            definition["mintable"],
            definition["can_enter_box"],
            definition["secret_hosts"],
        )


@pytest.fixture
def package(superuser: psycopg.Connection) -> Iterator[uuid.UUID]:
    [(pkg,)] = superuser.execute(
        "INSERT INTO m05_tools.installation_packages (publisher, name, version, identity_digest, "
        "manifest, archive_object, signature_objects, certificate_objects, signer, installed_by) "
        "VALUES ('my-co', 'tools', '1.0.0', %s, '{}'::jsonb, 'obj', ARRAY['sig'], ARRAY['cert'], "
        "'{}'::jsonb, 'usr_x') RETURNING id",
        ("sha256:" + "b" * 64,),
    ).fetchall()
    yield pkg


INSERT_TOOL = (
    "INSERT INTO m05_tools.installation_tool_versions (tool_id, schema_version, package_id, "
    "publisher, descriptor) VALUES (%s, 1, %s, %s, '{\"v\": 1}'::jsonb)"
)


def test_a_registered_tool_schema_version_is_immutable(
    superuser: psycopg.Connection, package: uuid.UUID
) -> None:
    superuser.execute(INSERT_TOOL, ("my_co.echo", package, "my-co"))
    tenant_ids = seed_m05(superuser, TENANT)
    assert tenant_ids
    for table in ("installation_tool_versions", "tenant_tool_versions"):
        with pytest.raises(errors.InsufficientPrivilege, match="immutable"):
            superuser.execute(f"UPDATE {SCHEMA}.{table} SET descriptor = '{{}}'::jsonb")  # noqa: S608
        # Nor deleted, so it cannot be registered again under the same version with another
        # descriptor.
        with pytest.raises(errors.InsufficientPrivilege, match="immutable"):
            superuser.execute(f"DELETE FROM {SCHEMA}.{table}")  # noqa: S608
    # Nobody but the owner holds UPDATE on either, so the trigger is the owner's own refusal.
    holders = superuser.execute(
        "SELECT r.rolname FROM pg_roles r, unnest(ARRAY['installation_tool_versions', "
        "'tenant_tool_versions']) t WHERE NOT r.rolsuper AND r.rolname NOT IN (%s, %s) "
        # The predefined pg_write_all_data writes every table by definition; no login holds it.
        "AND r.rolname NOT LIKE 'pg\\_%%' "
        "AND has_table_privilege(r.rolname, 'm05_tools.' || t, 'UPDATE')",
        (OWNER, MAINT),
    ).fetchall()
    assert holders == []


@pytest.mark.parametrize(
    ("tool", "publisher", "allowed"),
    [
        ("my_co.echo", "my-co", True),
        ("my_co.nested.echo", "my-co", True),
        ("files.read", "oaf", True),
        ("files.read", "my-co", False),
        ("acme.echo", "my-co", False),
        ("my_coecho.x", "my-co", False),
    ],
)
def test_a_packages_tools_are_named_under_its_publisher(
    superuser: psycopg.Connection, package: uuid.UUID, tool: str, publisher: str, allowed: bool
) -> None:
    if publisher == "oaf":
        superuser.execute(
            "UPDATE m05_tools.installation_packages SET publisher = 'oaf' WHERE id = %s", (package,)
        )
    if allowed:
        superuser.execute(INSERT_TOOL, (tool, package, publisher))
        return
    with pytest.raises(errors.CheckViolation):
        superuser.execute(INSERT_TOOL, (tool, package, publisher))


def test_a_tool_version_cannot_claim_another_publisher_than_its_packages(
    superuser: psycopg.Connection, package: uuid.UUID
) -> None:
    with pytest.raises(errors.ForeignKeyViolation):
        superuser.execute(INSERT_TOOL, ("acme.echo", package, "acme"))


def test_no_foreign_key_leaves_the_schema(superuser: psycopg.Connection) -> None:
    rows = superuser.execute(
        "SELECT conrelid::regclass::text, confrelid::regclass::text FROM pg_constraint c "
        "JOIN pg_namespace n ON n.oid = c.connamespace WHERE c.contype = 'f' "
        "AND (n.nspname = %s OR c.confrelid IN (SELECT k.oid FROM pg_class k "
        "JOIN pg_namespace m ON m.oid = k.relnamespace WHERE m.nspname = %s))",
        (SCHEMA, SCHEMA),
    ).fetchall()
    assert rows and all(
        a.startswith(f"{SCHEMA}.") and b.startswith(f"{SCHEMA}.") for a, b in rows
    ), rows


@pytest.mark.parametrize("table", ["installation_tool_versions", "tenant_tool_versions"])
def test_the_guard_reports_the_immutability_trigger_dropped(
    superuser: psycopg.Connection, owner_conn: Connection, table: str
) -> None:
    """The trigger is pinned (``manifest.TRIGGERS``): clean as migrated, a finding once dropped."""
    assert check(owner_conn, MANIFEST, phase=CURRENT_PHASE) == []
    owner_conn.rollback()
    superuser.execute(f"DROP TRIGGER tool_version_immutable ON {SCHEMA}.{table}")
    findings = check(owner_conn, MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    assert any(table in f and "tool_version_immutable" in f for f in findings), findings


def test_a_tool_version_cannot_be_deleted_and_registered_again(
    superuser: psycopg.Connection, package: uuid.UUID
) -> None:
    """The delete-and-reinsert rewrite: refused at the delete, so the version keeps its first
    descriptor. Only a tenant's claimed purge removes its rows (and the tenant with them)."""
    superuser.execute(INSERT_TOOL, ("my_co.echo", package, "my-co"))
    with pytest.raises(errors.InsufficientPrivilege, match="immutable"):
        superuser.execute(
            "DELETE FROM m05_tools.installation_tool_versions WHERE tool_id = 'my_co.echo'"
        )
    with pytest.raises(errors.UniqueViolation):
        superuser.execute(
            "INSERT INTO m05_tools.installation_tool_versions (tool_id, schema_version, "
            "package_id, publisher, descriptor) VALUES ('my_co.echo', 1, %s, 'my-co', "
            "'{\"v\": 2}'::jsonb)",
            (package,),
        )
    [(descriptor,)] = superuser.execute(
        "SELECT descriptor FROM m05_tools.installation_tool_versions WHERE tool_id = 'my_co.echo'"
    ).fetchall()
    assert descriptor == {"v": 1}
    # A tenant's version, likewise, until M2 has claimed the tenant's purge.
    seed_m05(superuser, TENANT)
    with pytest.raises(errors.InsufficientPrivilege, match="immutable"):
        superuser.execute(
            "DELETE FROM m05_tools.tenant_tool_versions WHERE tenant_id = %s", (TENANT,)
        )
    plant_claimed_purge(superuser, TENANT)
    superuser.execute("DELETE FROM m05_tools.tenant_tool_versions WHERE tenant_id = %s", (TENANT,))


def test_the_generic_dequeue_never_takes_an_oauth_refresh_job(
    tenants: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """Only oaf-api#43's refresh worker takes the kind: ``oaf.dequeue_job()`` skips it even when
    it is the oldest queued job, and still takes the plain job queued after it."""
    conn = tenants
    connection = _oauth_connection(conn, TENANT, "1 minute")
    with _login(install, fresh_db, "oaf_worker") as worker:
        worker.execute("SELECT oaf.enqueue_oauth_refresh(%s)", (connection,))
        worker.commit()
    conn.execute(
        "INSERT INTO oaf.jobs (tenant_id, kind, created_at) "
        "VALUES (%s, 'file_sweep', now() + interval '1 second')",
        (TENANT,),
    )
    with _login(install, fresh_db, "oaf_worker") as worker:
        taken = worker.execute("SELECT job_kind FROM oaf.dequeue_job()").fetchall()
        again = worker.execute("SELECT job_kind FROM oaf.dequeue_job()").fetchall()
        worker.commit()
    assert taken == [("file_sweep",)] and again == []
    assert _refresh_jobs(conn) == [(TENANT, connection, "queued")]


def test_an_mcp_servers_endpoint_and_connection_are_immutable(
    superuser: psycopg.Connection,
) -> None:
    """oaf-kernel#192: the host a broker route was answered with is the host M3 releases the
    server's secret for, because ``url`` and ``connection_id`` never change under one id. Refused
    from the superuser, so from every role; a refresh's and a delete's columns still move."""
    seed_m05(superuser, TENANT)
    [(server, url, connection)] = superuser.execute(
        f"SELECT id, url, connection_id FROM {SCHEMA}.mcp_servers WHERE tenant_id = %s",  # noqa: S608
        (TENANT,),
    ).fetchall()
    assert connection is not None
    for change, value in (
        ("url = %s", "https://elsewhere.example/mcp"),
        ("connection_id = %s", None),
    ):
        with pytest.raises(errors.InsufficientPrivilege, match="immutable"):
            superuser.execute(
                f"UPDATE {SCHEMA}.mcp_servers SET {change} WHERE id = %s",  # noqa: S608
                (value, server),
            )
    superuser.execute(
        f"UPDATE {SCHEMA}.mcp_servers SET status = 'ok', updated_at = now(), "  # noqa: S608
        "deleted_at = now() WHERE id = %s",
        (server,),
    )
    [(now_url, now_connection)] = superuser.execute(
        f"SELECT url, connection_id FROM {SCHEMA}.mcp_servers WHERE id = %s",  # noqa: S608
        (server,),
    ).fetchall()
    assert (now_url, now_connection) == (url, connection)
    # No application login holds UPDATE on either column, so the trigger is the refusal of the
    # owner and of the maintenance login (which holds the table's UPDATE for the purge path).
    holders = superuser.execute(
        "SELECT r.rolname, c FROM pg_roles r, unnest(ARRAY['url', 'connection_id']) c "
        "WHERE NOT r.rolsuper AND r.rolname NOT IN (%s, %s) AND r.rolname NOT LIKE 'pg\\_%%' "
        "AND has_column_privilege(r.rolname, 'm05_tools.mcp_servers', c, 'UPDATE')",
        (OWNER, MAINT),
    ).fetchall()
    assert holders == []


def test_the_guard_reports_the_mcp_endpoint_trigger_dropped(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    assert check(owner_conn, MANIFEST, phase=CURRENT_PHASE) == []
    owner_conn.rollback()
    superuser.execute(f"DROP TRIGGER mcp_server_endpoint_immutable ON {SCHEMA}.mcp_servers")
    findings = check(owner_conn, MANIFEST, phase=CURRENT_PHASE)
    owner_conn.rollback()
    assert any("mcp_server_endpoint_immutable" in f for f in findings), findings
