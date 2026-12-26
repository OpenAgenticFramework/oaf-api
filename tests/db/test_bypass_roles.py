# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every role that bypasses the tenant wall is bounded, and the bounds are true (oaf-api#145, #146).

Two halves. The guard refuses such a role when nobody declared what it may hold, and when it holds
more than was declared. And the narrow grants still carry every body they are for: Postgres checks
a statement's columns when it starts, rows or none, so running each body once is enough to find a
column that was left out.
"""

import dataclasses
import uuid

import psycopg
import pytest
from psycopg import errors, sql
from sqlalchemy.engine import Connection

from oaf_api.db.guard.check import check
from oaf_api.db.guard.manifest import (
    BOUNDED_ROLES,
    COLUMN_BOUNDED_FROM,
    COLUMN_BOUNDED_PRIVILEGES,
    COLUMN_BOUNDED_PRIVILEGES_FROM,
    COLUMN_BOUNDED_ROLES,
    CURRENT_PHASE,
    MANIFEST,
    NARROW_BYPASS_READS,
    ROLES,
    UNBOUNDED_BYPASS_ROLES,
    Manifest,
)
from tests.dbsupport import plant_claimed_purge

BYPASSING = sorted(r.name for r in ROLES if r.bypassrls)


def _findings(conn: Connection, manifest: Manifest = MANIFEST) -> list[str]:
    try:
        return check(conn, manifest, phase=CURRENT_PHASE)
    finally:
        conn.rollback()


def test_every_bypassing_role_is_declared_once() -> None:
    assert BYPASSING, "no role bypasses the wall, so nothing below is about anything"
    undeclared = [
        r for r in BYPASSING if r not in BOUNDED_ROLES and r not in UNBOUNDED_BYPASS_ROLES
    ]
    assert undeclared == []
    assert not set(BOUNDED_ROLES) & set(UNBOUNDED_BYPASS_ROLES)
    # The exemption is for the maintenance login alone; another one is a decision to review here.
    assert set(UNBOUNDED_BYPASS_ROLES) == {"oaf_maint"}


def test_every_column_bound_is_on_a_relation_the_role_is_bounded_to() -> None:
    """A column bound on a relation missing from ``BOUNDED_ROLES`` is a typo in one of the two."""
    for role in BYPASSING:
        relations = set(BOUNDED_ROLES.get(role, {}))
        for table in (COLUMN_BOUNDED_ROLES, COLUMN_BOUNDED_PRIVILEGES):
            assert set(table.get(role, {})) <= relations, role
        columned = set(COLUMN_BOUNDED_ROLES.get(role, {})) | set(
            COLUMN_BOUNDED_PRIVILEGES.get(role, {})
        )
        assert set(COLUMN_BOUNDED_FROM.get(role, {})) <= columned, role
        for name, privileges in COLUMN_BOUNDED_PRIVILEGES_FROM.get(role, {}).items():
            assert set(privileges) <= set(COLUMN_BOUNDED_PRIVILEGES[role][name]), (role, name)


@pytest.mark.parametrize("role", BYPASSING)
def test_the_guard_refuses_a_bypassing_role_nobody_bounded(
    owner_conn: Connection, role: str
) -> None:
    forgotten = dataclasses.replace(
        MANIFEST,
        bounded_roles={r: b for r, b in BOUNDED_ROLES.items() if r != role},
        unbounded_bypass_roles={r: w for r, w in UNBOUNDED_BYPASS_ROLES.items() if r != role},
    )
    reported = [f for f in _findings(owner_conn, forgotten) if "no bound is declared" in f]
    assert [f.split(":")[0] for f in reported] == [f"role {role}"]


@pytest.mark.parametrize(
    ("grant", "finding"),
    [
        (
            "SELECT ON m03_vault.secrets TO oaf_purge",
            "role oaf_purge: holds table-level SELECT on m03_vault.secrets",
        ),
        (
            "SELECT (ciphertext) ON m03_vault.secrets TO oaf_purge",
            "role oaf_purge: holds SELECT on m03_vault.secrets.ciphertext",
        ),
        (
            "UPDATE ON m06_agents.agents TO oaf_purge",
            "role oaf_purge: holds UPDATE on m06_agents.agents",
        ),
        (
            "SELECT ON m01_identity.users TO oaf_purge",
            "role oaf_purge: holds SELECT on m01_identity.users",
        ),
        (
            "SELECT ON oaf.oaf_internal_idempotency TO oaf_internal_sweep",
            "role oaf_internal_sweep: holds table-level SELECT on oaf.oaf_internal_idempotency",
        ),
        (
            "SELECT (secret_id) ON m04_providers.providers TO oaf_fleet",
            "role oaf_fleet: holds a privilege on m04_providers.providers.secret_id",
        ),
        (
            "SELECT (payload) ON m06_agents.outbox TO m06_agents_outbox_reader",
            "role m06_agents_outbox_reader: holds a privilege on m06_agents.outbox.payload",
        ),
        (
            "SELECT ON m02_tenancy.tenants TO oaf_data_migration",
            "role oaf_data_migration: holds SELECT on m02_tenancy.tenants",
        ),
    ],
)
def test_the_guard_refuses_a_grant_past_the_bound(
    superuser: psycopg.Connection, owner_conn: Connection, grant: str, finding: str
) -> None:
    assert _findings(owner_conn) == []
    superuser.execute(f"GRANT {grant}")
    findings = _findings(owner_conn)
    assert any(f.startswith(finding) for f in findings), findings
    # A table grant is reported again for each column it opens, and nobody else is named.
    assert all(f.startswith(finding.partition(":")[0] + ":") for f in findings), findings


# The other repositories' modules (OpenAgenticFramework#229), each with the revision before the one
# that narrows its reads: where an install of 2026.12.42 stands.
BEFORE_NARROWING = {
    "m09_orchestrator": "0004g_web_access_backfill",
    "m10_runner": "0007_sweep_needs_claim",
    "m11_triggers": "0014_schedule_batch_isolation",
}


def _external_reads(module: str) -> dict[tuple[str, str], frozenset[str]]:
    """(role, relation) -> the columns it may read once the module's narrowing revision has run."""
    found: dict[tuple[str, str], frozenset[str]] = {}
    for role in BYPASSING:
        for name, columns in COLUMN_BOUNDED_ROLES.get(role, {}).items():
            if COLUMN_BOUNDED_FROM.get(role, {}).get(name) == NARROW_BYPASS_READS[module]:
                found[role, name] = columns
        for name, privileges in COLUMN_BOUNDED_PRIVILEGES.get(role, {}).items():
            since = (
                COLUMN_BOUNDED_PRIVILEGES_FROM.get(role, {})
                .get(name, {})
                .get("SELECT", COLUMN_BOUNDED_FROM.get(role, {}).get(name))
            )
            if since == NARROW_BYPASS_READS[module]:
                found[role, name] = privileges["SELECT"]
    return found


@pytest.mark.parametrize(("module", "before"), sorted(BEFORE_NARROWING.items()))
def test_another_repositorys_narrow_reads_are_owed_only_once_its_revision_has_run(
    superuser: psycopg.Connection, owner_conn: Connection, module: str, before: str
) -> None:
    """The guard runs in this repository's migrate step, before the other services' own, so on an
    upgrade it meets their tables still at the wide grant. That is the prior state and passes; the
    same grant after the revision is a finding, and the narrow one is not."""
    reads = _external_reads(module)
    assert {role for role, _ in reads} >= {"oaf_purge"}, reads
    superuser.execute(f"CREATE SCHEMA IF NOT EXISTS {module} AUTHORIZATION oaf_owner")
    superuser.execute("SET ROLE oaf_owner")
    superuser.execute(f"CREATE TABLE {module}.alembic_version (version_num varchar(32))")
    superuser.execute(f"INSERT INTO {module}.alembic_version VALUES ('{before}')")
    columns: dict[str, set[str]] = {}
    for (_, name), named in reads.items():
        columns.setdefault(name, {"beyond"}).update(named)
    for name, wanted in columns.items():
        body = ", ".join(f"{column} text" for column in sorted(wanted))
        superuser.execute(f"CREATE TABLE {name} ({body})")
    for role, name in reads:
        superuser.execute(f"GRANT SELECT ON {name} TO {role}")

    def about_reads() -> list[str]:
        return [f for f in _findings(owner_conn) if "(bounded to columns" in f]

    assert about_reads() == []
    # Every other bound of these roles is owed all along: only the read waits.
    for role, name in reads:
        if "UPDATE" in COLUMN_BOUNDED_PRIVILEGES.get(role, {}).get(name, {}):
            superuser.execute(f"GRANT UPDATE (beyond) ON {name} TO {role}")
            assert any(
                f.startswith(f"role {role}: holds UPDATE on {name}.beyond") for f in about_reads()
            )
            superuser.execute(f"REVOKE UPDATE (beyond) ON {name} FROM {role}")

    after = NARROW_BYPASS_READS[module].partition("/")[2]
    superuser.execute(f"UPDATE {module}.alembic_version SET version_num = '{after}'")
    findings = about_reads()
    for role, name in reads:
        assert any(
            f.startswith(f"role {role}: holds table-level SELECT on {name} ") for f in findings
        ), (role, name)
    for (role, name), named in reads.items():
        superuser.execute(f"REVOKE SELECT ON {name} FROM {role}")
        if named:
            superuser.execute(f"GRANT SELECT ({', '.join(sorted(named))}) ON {name} TO {role}")
    assert about_reads() == []


def test_the_purge_owner_reads_no_tenant_table_whole(superuser: psycopg.Connection) -> None:
    """Read from the catalogue and not through the manifest's bound, which could be wrong too."""
    whole = superuser.execute(
        "SELECT n.nspname || '.' || c.relname FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE c.relkind IN ('r', 'p') AND n.nspname ~ '^(oaf$|m[0-9]{2}_)' "
        "AND has_table_privilege('oaf_purge', c.oid, 'SELECT') ORDER BY 1"
    ).fetchall()
    # Ids, times and counts, each read by a condition of the claim or the completion.
    assert [r[0] for r in whole] == [
        "m02_tenancy.purge_schedule",
        "m18_files.tenant_tombstones",
        "oaf.lifecycle_ops",
    ]


def _owned(conn: psycopg.Connection, name: str) -> list[str]:
    """The schemas holding a function ``name`` owned by a role that bypasses the wall."""
    return [
        r[0]
        for r in conn.execute(
            "SELECT n.nspname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "JOIN pg_roles r ON r.oid = p.proowner "
            "WHERE p.proname = %s AND r.rolbypassrls AND NOT r.rolsuper ORDER BY 1",
            (name,),
        ).fetchall()
    ]


def test_every_purge_body_runs_on_the_narrow_grants(superuser: psycopg.Connection) -> None:
    tenant = uuid.uuid4()
    plant_claimed_purge(superuser, tenant)
    assert superuser.execute("SELECT oaf.claim_grace_end_purge()").fetchone() == (tenant,)
    superuser.execute("SELECT oaf.count_purges_held_by_buyers()")
    schemas = _owned(superuser, "purge_tenant_rows")
    assert {"m01_identity", "m03_vault", "m08_workflows", "m15_assistant"} <= set(schemas), schemas
    for schema in schemas:
        superuser.execute(
            sql.SQL("SELECT {}.purge_tenant_rows(%s)").format(sql.Identifier(schema)), (tenant,)
        )
    superuser.execute("SELECT oaf.claim_tenant_purge()")
    superuser.execute("SELECT oaf.complete_tenant_purge(%s)", (tenant,))
    superuser.execute("SELECT * FROM m18_files.purge_health()")
    superuser.execute("SELECT oaf.complete_grace_end_purge(%s)", (tenant,))
    assert superuser.execute(
        "SELECT count(*) FROM m02_tenancy.tenants WHERE id = %s", (tenant,)
    ).fetchone() == (0,)


def test_every_reader_and_sweep_body_runs_on_the_narrow_grants(
    superuser: psycopg.Connection,
) -> None:
    readers, enqueuers = _owned(superuser, "read_outbox"), _owned(superuser, "enqueue_event_job")
    assert len(readers) >= 10 and len(enqueuers) >= 8, (readers, enqueuers)
    for schema in readers:
        superuser.execute(
            sql.SQL("SELECT * FROM {}.read_outbox(0, 10)").format(sql.Identifier(schema))
        )
    for schema in enqueuers:
        # The event is not there, which the body can only say once it has read the outbox.
        with pytest.raises(errors.NoDataFound, match="no such event"):
            superuser.execute(
                sql.SQL("SELECT {}.enqueue_event_job(%s, 'c')").format(sql.Identifier(schema)),
                (uuid.uuid4(),),
            )
    superuser.execute("SELECT * FROM oaf.provider_error_rates()")
    superuser.execute("SELECT oaf.sweep_internal_idempotency()")
