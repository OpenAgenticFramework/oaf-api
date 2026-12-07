# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The maintenance services' own logins (oaf-api#402; coordinator ruling on
OpenAgenticFramework/OpenAgenticFramework#71, 2026-11-16).

``oaf-files-maintenance``, ``oaf-orchestrator-consumers`` and the runner's maintenance jobs stop
logging in as ``oaf_maint``, and the trigger service gets its own two (oaf-triggers#24): the
lifecycle consumer's apply login and the firing loop's, which takes the firing-job dequeue and
finish from the shared ``oaf_worker``. For each login, its whole authority and a planted violation
for every check that is meant to hold it there:

* the attributes: LOGIN, no membership, owning nothing, ``CONNECT`` and no ``TEMP`` or
  ``CREATE``; only the files login bypasses the wall;
* the security-definer functions it can execute are **exactly** the ones its code calls -- and one
  granted besides is found by the guard; one taken away is found too;
* the schemas it can enter, exactly;
* the relations it can reach: the files login reaches the listed columns and nothing wider, the
  other two nothing at all on this database;
* it logs in with the password file bootstrap wrote, and one action outside its grants is refused
  on that login;
* the files login runs a real maintenance pass on its own.

The orchestrator's and the runner's logins hold nothing on this database: the definers they
call, and the orchestrator's cursor table, are created by those repositories' chains, which grant
them (oaf-orchestrator#44's 0003f, oaf-runner#56's 0004). This database runs neither chain, so the
guard refuses either login holding them here. Those repositories' database jobs run this guard
after their own chains, which is where the pins are measured against the grants they make.
"""

import dataclasses
import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import psycopg
import pytest
from oaf_kernel.db.engine import create_engine
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.db.guard.check import check
from oaf_api.db.guard.manifest import (
    CURRENT_PHASE,
    FILES_MAINTENANCE,
    M09_CONSUMERS_LOGIN,
    M11_DEFINER,
    MANIFEST,
    ORCHESTRATOR_CONSUMERS,
    RUNNER_MAINTENANCE,
    TRIGGERS_MAINTENANCE,
    TRIGGERS_WORKER,
    Manifest,
)
from tests.dbsupport import Install, plant_claimed_purge
from tests.purge_rows import TENANT_TABLES, counts, seed_all

LOGINS = (
    FILES_MAINTENANCE,
    ORCHESTRATOR_CONSUMERS,
    RUNNER_MAINTENANCE,
    TRIGGERS_MAINTENANCE,
    TRIGGERS_WORKER,
)

# Written out from the code that calls them (``m02_tenancy.purge``, ``m18_files.purge``), not read
# from the manifest the guard checks, so neither can drift alone.
FILES_DEFINERS = {
    "oaf.claim_grace_end_purge()",
    "oaf.complete_grace_end_purge(uuid)",
    "oaf.count_purges_held_by_buyers()",
    "oaf.purge_tenant_authority_rows(uuid)",
    "oaf.claim_tenant_purge()",
    "oaf.complete_tenant_purge(uuid)",
    "m18_files.purge_health()",
    "m01_identity.purge_tenant_rows(uuid)",
    "m03_vault.purge_tenant_rows(uuid)",
    "m04_providers.purge_tenant_rows(uuid)",
    "m05_tools.purge_tenant_rows(uuid)",
    "m06_agents.purge_tenant_rows(uuid)",
    # oaf-api#52: M15's purge lands with its tables, granted to this login.
    "m15_assistant.purge_tenant_rows(uuid)",
    "m08_workflows.purge_tenant_rows(uuid)",
    "m12_outside_doors.purge_tenant_rows(uuid)",
    "m13_observability.purge_tenant_rows(uuid)",
    "m18_files.purge_tenant_rows(uuid)",
}
FILES_COLUMNS = {
    "m18_files.installation_objects": {"id", "kind"},
    "m05_tools.connections": {"tenant_id"},
    "m06_agents.agents": {"tenant_id"},
    "m06_agents.agent_versions": {"tenant_id"},
    "m06_agents.edit_locks": {"tenant_id"},
    "m06_agents.threads": {"tenant_id"},
    "m06_agents.thread_messages": {"tenant_id"},
}
FILES_SCHEMAS = {
    "oaf",
    "m01_identity",
    "m03_vault",
    "m04_providers",
    "m05_tools",
    "m06_agents",
    "m15_assistant",
    "m08_workflows",
    "m12_outside_doors",
    "m13_observability",
    "m18_files",
}
# The trigger service's firing login on this database (oaf-triggers#24), written out from
# ``oaf_triggers.schedules.loop``: the dequeue and the finish, and the two context functions the
# kernel's scoped transaction and M11's walls call. A81 and M11's tables are oaf-triggers' chain's.
TRIGGERS_WORKER_DEFINERS = {
    "oaf.dequeue_firing_job(text)",
    "oaf.finish_firing_job(uuid,boolean)",
    "oaf.current_tenant()",
    "oaf.current_credential_kind()",
}
DEFINERS = {
    FILES_MAINTENANCE: FILES_DEFINERS,
    ORCHESTRATOR_CONSUMERS: set(),
    RUNNER_MAINTENANCE: set(),
    TRIGGERS_MAINTENANCE: set(),
    TRIGGERS_WORKER: TRIGGERS_WORKER_DEFINERS,
}
SCHEMAS = {
    FILES_MAINTENANCE: FILES_SCHEMAS,
    ORCHESTRATOR_CONSUMERS: set(),
    RUNNER_MAINTENANCE: set(),
    TRIGGERS_MAINTENANCE: set(),
    TRIGGERS_WORKER: {"oaf"},
}
COLUMNS = {
    FILES_MAINTENANCE: FILES_COLUMNS,
    ORCHESTRATOR_CONSUMERS: {},
    RUNNER_MAINTENANCE: {},
    TRIGGERS_MAINTENANCE: {},
    TRIGGERS_WORKER: {},
}

# A definer on main that none of them may hold: M17's operator listing.
OTHER_DEFINER = "oaf.list_maintenance_records(text,integer,text)"
_SYSTEM = (
    "n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_toast%%'"
)


def _findings(conn: Connection, manifest: Manifest = MANIFEST) -> list[str]:
    try:
        return check(conn, manifest, phase=CURRENT_PHASE)
    finally:
        conn.rollback()


def _assert_reported(findings: list[str], want: str) -> None:
    assert any(want in f for f in findings), f"{want!r} not in {findings}"


def _mine(findings: list[str], login: str) -> list[str]:
    return [f for f in findings if login in f]


def _definers(conn: psycopg.Connection, login: str) -> set[str]:
    conn.execute("SET search_path TO pg_catalog")
    return {
        r[0]
        for r in conn.execute(
            "SELECT p.oid::regprocedure::text FROM pg_proc p "
            f"JOIN pg_namespace n ON n.oid = p.pronamespace WHERE p.prosecdef AND {_SYSTEM} "
            "AND has_function_privilege(%s, p.oid, 'EXECUTE')",
            (login,),
        ).fetchall()
    }


def _columns(conn: psycopg.Connection, login: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for table, column in conn.execute(
        "SELECT n.nspname || '.' || c.relname, a.attname FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped "
        f"WHERE {_SYSTEM} AND c.relkind IN ('r', 'p', 'v', 'm', 'f') "
        "AND has_column_privilege(%s, c.oid, a.attnum, 'SELECT,INSERT,UPDATE,REFERENCES')",
        (login,),
    ).fetchall():
        out.setdefault(table, set()).add(column)
    return out


def _table_level(conn: psycopg.Connection, login: str) -> set[str]:
    return {
        r[0]
        for r in conn.execute(
            "SELECT n.nspname || '.' || c.relname FROM pg_class c "
            f"JOIN pg_namespace n ON n.oid = c.relnamespace WHERE {_SYSTEM} "
            "AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND CASE WHEN c.relkind = 'S' "
            "THEN has_sequence_privilege(%(r)s, c.oid, 'USAGE,SELECT,UPDATE') "
            "ELSE has_table_privilege(%(r)s, c.oid, "
            "'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') END",
            {"r": login},
        ).fetchall()
    }


# ------------------------------------------------------------------------------- what each holds


@pytest.mark.parametrize("login", LOGINS)
def test_each_login_is_a_login_with_nothing_else(
    superuser: psycopg.Connection, fresh_db: str, login: str
) -> None:
    row = superuser.execute(
        "SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolreplication "
        "FROM pg_roles WHERE rolname = %s",
        (login,),
    ).fetchone()
    assert row == (True, False, False, False, login == FILES_MAINTENANCE, False)
    assert superuser.execute(
        "SELECT count(*) FROM pg_auth_members m JOIN pg_roles u ON u.oid = m.member "
        "WHERE u.rolname = %s",
        (login,),
    ).fetchone() == (0,)
    owned = superuser.execute(
        "SELECT 1 FROM pg_class WHERE relowner = %(o)s::regrole UNION ALL "
        "SELECT 1 FROM pg_proc WHERE proowner = %(o)s::regrole UNION ALL "
        "SELECT 1 FROM pg_namespace WHERE nspowner = %(o)s::regrole",
        {"o": login},
    ).fetchall()
    assert owned == []
    db_privs = superuser.execute(
        "SELECT has_database_privilege(%(r)s, %(d)s, 'CONNECT'), "
        "has_database_privilege(%(r)s, %(d)s, 'TEMP'), "
        "has_database_privilege(%(r)s, %(d)s, 'CREATE')",
        {"r": login, "d": fresh_db},
    ).fetchone()
    assert db_privs == (True, False, False)


@pytest.mark.parametrize("login", LOGINS)
def test_each_login_executes_exactly_the_definers_its_code_calls(
    superuser: psycopg.Connection, login: str
) -> None:
    assert _definers(superuser, login) == DEFINERS[login]


@pytest.mark.parametrize("login", LOGINS)
def test_each_login_enters_exactly_its_schemas(superuser: psycopg.Connection, login: str) -> None:
    held = {
        r[0]
        for r in superuser.execute(
            f"SELECT n.nspname FROM pg_namespace n WHERE {_SYSTEM} "
            "AND has_schema_privilege(%s, n.oid, 'USAGE')",
            (login,),
        ).fetchall()
    }
    assert held == SCHEMAS[login]


@pytest.mark.parametrize("login", LOGINS)
def test_each_login_reaches_exactly_its_columns_and_no_whole_table(
    superuser: psycopg.Connection, login: str
) -> None:
    assert _columns(superuser, login) == COLUMNS[login]
    assert _table_level(superuser, login) == set()


def test_the_guard_finds_nothing_about_the_logins_on_a_clean_install(
    owner_conn: Connection,
) -> None:
    """The control every planted violation below is read against."""
    findings = _findings(owner_conn)
    assert findings == []


# ------------------------------------------------------------- planted violations, per check


@pytest.mark.parametrize("login", LOGINS)
def test_a_definer_granted_besides_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection, login: str
) -> None:
    superuser.execute(f"GRANT EXECUTE ON FUNCTION {OTHER_DEFINER} TO {login}")
    _assert_reported(
        _findings(owner_conn), f"definer {OTHER_DEFINER}: executable by {login} (not allowlisted)"
    )


def test_a_pinned_grant_taken_away_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    superuser.execute(
        f"REVOKE EXECUTE ON FUNCTION oaf.claim_tenant_purge() FROM {FILES_MAINTENANCE}"
    )
    _assert_reported(_findings(owner_conn), "definer oaf.claim_tenant_purge()")


@pytest.mark.parametrize("login", LOGINS)
def test_a_schema_entered_besides_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection, login: str
) -> None:
    superuser.execute(f"GRANT USAGE ON SCHEMA m17_setup TO {login}")
    _assert_reported(_findings(owner_conn), f"schema m17_setup: {login} holds USAGE (not pinned)")


@pytest.mark.parametrize(
    ("login", "attribute", "reported"),
    [
        (RUNNER_MAINTENANCE, "BYPASSRLS", "bypassrls=True (pinned False)"),
        (ORCHESTRATOR_CONSUMERS, "CREATEDB", "createdb=True (pinned False)"),
        (FILES_MAINTENANCE, "NOBYPASSRLS", "bypassrls=False (pinned True)"),
    ],
)
def test_a_changed_attribute_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection, login: str, attribute: str, reported: str
) -> None:
    superuser.execute(f"ALTER ROLE {login} {attribute}")
    try:
        _assert_reported(_findings(owner_conn), f"role {login}: {reported}")
    finally:
        # Roles are cluster-wide, so the next test's fresh database would inherit the plant.
        opposite = attribute[2:] if attribute.startswith("NO") else f"NO{attribute}"
        superuser.execute(f"ALTER ROLE {login} {opposite}")


@pytest.mark.parametrize("login", LOGINS)
def test_a_membership_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection, login: str
) -> None:
    superuser.execute(f"GRANT oaf_purge TO {login}")
    try:
        _assert_reported(
            _findings(owner_conn), f"role {login}: member of ['oaf_purge'] (pinned [])"
        )
    finally:
        superuser.execute(f"REVOKE oaf_purge FROM {login}")


def test_any_relation_privilege_for_the_runners_tableless_login_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    superuser.execute(f"GRANT SELECT (tenant_id) ON m06_agents.agents TO {RUNNER_MAINTENANCE}")
    _assert_reported(
        _findings(owner_conn),
        f"role {RUNNER_MAINTENANCE}: holds a privilege on relation m06_agents.agents "
        "(it may hold none)",
    )


def test_the_firing_dequeue_given_back_to_the_shared_worker_login_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """oaf-triggers#24: ``oaf_worker`` lost the dequeue and the finish at oaf/0027; either granted
    back is a finding, and either taken from the trigger service's login is one too."""
    for signature in ("oaf.dequeue_firing_job(text)", "oaf.finish_firing_job(uuid,boolean)"):
        superuser.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO oaf_worker")
        _assert_reported(
            _findings(owner_conn),
            f"definer {signature}: executable by oaf_worker (not allowlisted)",
        )
        superuser.execute(f"REVOKE EXECUTE ON FUNCTION {signature} FROM oaf_worker")
        superuser.execute(f"REVOKE EXECUTE ON FUNCTION {signature} FROM {TRIGGERS_WORKER}")
        _assert_reported(_findings(owner_conn), f"definer {signature}: executable by []")
        superuser.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO {TRIGGERS_WORKER}")


def test_a_relation_outside_the_triggers_maintenance_logins_bound_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """Bounded to M11's ``lifecycle_cursor`` (oaf-triggers#24), so anything else is a finding."""
    superuser.execute(f"GRANT SELECT (tenant_id) ON m06_agents.agents TO {TRIGGERS_MAINTENANCE}")
    _assert_reported(
        _findings(owner_conn),
        f"role {TRIGGERS_MAINTENANCE}: holds SELECT on m06_agents.agents "
        "(bounded to SELECT,UPDATE on m11_triggers.lifecycle_cursor)",
    )


def test_a_relation_outside_the_orchestrator_logins_bound_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """Bounded to ``lifecycle_cursor`` (oaf-orchestrator#44), so anything else is a finding."""
    superuser.execute(f"GRANT SELECT (tenant_id) ON m06_agents.agents TO {ORCHESTRATOR_CONSUMERS}")
    _assert_reported(
        _findings(owner_conn),
        f"role {ORCHESTRATOR_CONSUMERS}: holds SELECT on m06_agents.agents "
        "(bounded to SELECT,UPDATE on m09_orchestrator.lifecycle_cursor)",
    )


@pytest.mark.parametrize(
    ("grant", "reported"),
    [
        # A whole table where a column is pinned: the login bypasses the wall, so this reads every
        # tenant's agents.
        (
            "GRANT SELECT ON m06_agents.agents TO {login}",
            "holds table-level SELECT on m06_agents.agents",
        ),
        # Another column of a pinned table.
        (
            "GRANT SELECT (name) ON m06_agents.agents TO {login}",
            "holds a privilege on m06_agents.agents.name",
        ),
        # A write on a pinned column.
        (
            "GRANT UPDATE (kind) ON m18_files.installation_objects TO {login}",
            "holds UPDATE on m18_files.installation_objects",
        ),
        # A table outside the bound altogether.
        (
            "GRANT SELECT (tenant_id) ON m18_files.files TO {login}",
            "holds SELECT on m18_files.files",
        ),
    ],
    ids=["whole-table", "other-column", "write", "other-table"],
)
def test_a_wider_grant_for_the_files_login_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection, grant: str, reported: str
) -> None:
    superuser.execute(grant.format(login=FILES_MAINTENANCE))
    _assert_reported(_findings(owner_conn), f"role {FILES_MAINTENANCE}: {reported}")


# ------------------------------------------------------------------ the logins themselves


async def _engine(install: Install, login: str, database: str) -> AsyncEngine:
    assert (install.secrets_dir / f"{login}.password").stat().st_mode & 0o777 == 0o400
    return create_engine(install.url(login, database))


@pytest.mark.parametrize(
    ("login", "refused"),
    [
        # A column of a table it may read only the tenant id of.
        (FILES_MAINTENANCE, "SELECT name FROM m06_agents.agents"),
        # A row it may look up and never write.
        (FILES_MAINTENANCE, "DELETE FROM m18_files.installation_objects"),
        (ORCHESTRATOR_CONSUMERS, "SELECT oaf.claim_grace_end_purge()"),
        (RUNNER_MAINTENANCE, "SELECT oaf.claim_tenant_purge()"),
        (TRIGGERS_MAINTENANCE, "SELECT * FROM oaf.dequeue_firing_job('schedule_firing')"),
        (TRIGGERS_WORKER, "SELECT oaf.claim_grace_end_purge()"),
    ],
    ids=["files-column", "files-write", "orchestrator", "runner", "triggers-maint", "triggers"],
)
async def test_each_login_logs_in_as_itself_and_is_refused_what_it_was_not_granted(
    install: Install, fresh_db: str, login: str, refused: str
) -> None:
    engine = await _engine(install, login, fresh_db)
    try:
        async with engine.connect() as conn:
            assert (await conn.execute(text("SELECT current_user"))).scalar_one() == login
            with pytest.raises(ProgrammingError, match="permission denied"):
                await conn.execute(text(refused))
    finally:
        await engine.dispose()


@pytest.fixture
async def files_engine(install: Install, fresh_db: str) -> AsyncIterator[AsyncEngine]:
    engine = await _engine(install, FILES_MAINTENANCE, fresh_db)
    yield engine
    await engine.dispose()


async def test_the_files_login_runs_a_maintenance_pass_on_its_own(
    files_engine: AsyncEngine, superuser: psycopg.Connection, tmp_path: Path
) -> None:
    """``oaf-files-maintenance``'s whole pass on its own login: two tenants past their grace are
    completed, one of them holding a row in every M5 and M6 tenant table (oaf-api#372: before
    those modules' purges it was held claimed for good), a live tenant's rows in both are left
    alone, and nothing in between is refused for want of a grant."""
    from oaf_api.m18_files.maintenance import maintenance_pass
    from oaf_api.m18_files.store_local import LocalDiskStore

    gone, with_rows, live = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    for tenant in (gone, with_rows):
        plant_claimed_purge(superuser, tenant)
        superuser.execute(
            "UPDATE m02_tenancy.purge_schedule SET claimed_at = NULL WHERE tenant_id = %s",
            (tenant,),
        )
    for tenant in (with_rows, live):
        seed_all(superuser, tenant)
    live_before = {s: counts(superuser, s, live) for s in TENANT_TABLES}
    assert all(n > 0 for c in live_before.values() for n in c.values()), live_before
    root = tmp_path / "objects"
    root.mkdir()
    purged, removed, stalled, _ = await maintenance_pass(files_engine, LocalDiskStore(root))
    assert (purged, removed, stalled) == (2, 0, 0)
    remaining = {r[0] for r in superuser.execute("SELECT id FROM m02_tenancy.tenants").fetchall()}
    assert gone not in remaining and with_rows not in remaining
    for schema, tables in TENANT_TABLES.items():
        assert counts(superuser, schema, with_rows) == dict.fromkeys(tables, 0), schema
        assert counts(superuser, schema, live) == live_before[schema], schema


# ------------------------------------------- an application role admitted on an installation table
#
# ``lifecycle_cursor`` is oaf-orchestrator's table and absent here, so the admission the manifest
# makes for it (``INSTALLATION_TABLE_LOGINS``) is measured on an installation table this database
# does have, through a copy of the manifest that admits the orchestrator's login there instead.
_STAND_IN = "m03_vault.master_keys"


def _admitting(revision: str) -> Manifest:
    return dataclasses.replace(
        MANIFEST,
        installation_table_logins={_STAND_IN: {ORCHESTRATOR_CONSUMERS: revision}},
        bounded_roles={
            **MANIFEST.bounded_roles,
            ORCHESTRATOR_CONSUMERS: {_STAND_IN: frozenset({"SELECT", "UPDATE"})},
        },
    )


def test_an_admitted_login_on_its_installation_table_is_clean(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The control for the three below: admitted at a revision that has run, within its bound."""
    superuser.execute(f"GRANT SELECT, UPDATE ON {_STAND_IN} TO {ORCHESTRATOR_CONSUMERS}")
    assert _findings(owner_conn, _admitting("m03_vault/0001_vault")) == []
    # And the real manifest admits nobody there.
    _assert_reported(
        _findings(owner_conn),
        f"{_STAND_IN}: installation table reachable by application role {ORCHESTRATOR_CONSUMERS}",
    )


def test_an_admitted_login_before_its_revision_has_run_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """0003f has not run on this database, so the grant it makes is not owed and not excused."""
    superuser.execute(f"GRANT SELECT, UPDATE ON {_STAND_IN} TO {ORCHESTRATOR_CONSUMERS}")
    findings = _findings(owner_conn, _admitting(M09_CONSUMERS_LOGIN))
    _assert_reported(
        findings,
        f"{_STAND_IN}: installation table reachable by application role {ORCHESTRATOR_CONSUMERS}",
    )
    _assert_reported(findings, f"{_STAND_IN}: reachable table not in the manifest")


def test_another_application_role_on_an_admitting_table_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The admission names one login: the worker beside it is still refused, by both checks."""
    superuser.execute(f"GRANT SELECT, UPDATE ON {_STAND_IN} TO {ORCHESTRATOR_CONSUMERS}")
    superuser.execute(f"GRANT SELECT ON {_STAND_IN} TO oaf_worker")
    findings = _findings(owner_conn, _admitting("m03_vault/0001_vault"))
    _assert_reported(
        findings, f"{_STAND_IN}: installation table reachable by application role oaf_worker"
    )
    _assert_reported(findings, f"{_STAND_IN}: reachable table not in the manifest")
    assert not _mine(
        [f for f in findings if "installation table reachable" in f], ORCHESTRATOR_CONSUMERS
    ), findings


def test_a_wider_grant_for_an_admitted_login_is_reported(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """Admission is not a bound: a DELETE on the admitted table is the bound's finding."""
    superuser.execute(f"GRANT SELECT, UPDATE, DELETE ON {_STAND_IN} TO {ORCHESTRATOR_CONSUMERS}")
    _assert_reported(
        _findings(owner_conn, _admitting("m03_vault/0001_vault")),
        f"role {ORCHESTRATOR_CONSUMERS}: holds DELETE on {_STAND_IN}",
    )


@pytest.mark.parametrize(
    ("grant", "reported"),
    [
        # The whole authority row where two columns are pinned: the owner bypasses no wall here
        # (the table has none), so this would read every tenant's parent link and suspension.
        (
            "GRANT SELECT ON oaf.tenant_links TO {role}",
            "holds table-level SELECT on oaf.tenant_links",
        ),
        (
            "GRANT SELECT (suspended_by) ON oaf.tenant_links TO {role}",
            "holds a privilege on oaf.tenant_links.suspended_by",
        ),
    ],
    ids=["table", "column"],
)
def test_m11_owner_reads_two_columns_of_tenant_links_and_no_more(
    superuser: psycopg.Connection, owner_conn: Connection, grant: str, reported: str
) -> None:
    """oaf-triggers#1: A79 and A80 ask whether a tenant is active, and that is all M11's owner
    may read of the authority copy (m02_tenancy/0029). The clean database is the control."""
    assert not any(M11_DEFINER in f for f in _findings(owner_conn))
    superuser.execute(grant.format(role=M11_DEFINER))
    _assert_reported(_findings(owner_conn), f"role {M11_DEFINER}: {reported}")
