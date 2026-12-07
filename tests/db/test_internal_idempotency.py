# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The two internal-call idempotency tables, their wall, their privileges and the 24-hour sweep.

Both directions of every claim, because a guard that passes either way is not a guard:

* the guard is green with both tables **and** reports a finding with the policy dropped, with
  ``FORCE`` taken off, and with a second policy added;
* ``oaf_sweeper`` **can** run the definer **and cannot** read or write either table;
* the sweep reaps rows older than 24 hours from **both** tables and keeps younger ones;
* a twin of the definer owned by ``oaf_owner`` instead of the bypassing owner reaps **nothing**
  from the tenant table while returning success — the failure the real owner exists to avoid.
"""

import dataclasses
import uuid
from collections.abc import Iterator

import psycopg
import pytest
from oaf_kernel.internal.idempotency import (
    LOGIN_PRIVILEGES,
    TENANT_POLICY,
    TENANT_POLICY_NAME,
    guard_entries,
)
from sqlalchemy.engine import Connection

from oaf_api.db.guard.check import check
from oaf_api.db.guard.manifest import (
    APP,
    CURRENT_PHASE,
    IDEMPOTENCY_INSTALLATION_TABLE,
    IDEMPOTENCY_SCHEMA,
    IDEMPOTENCY_TENANT_POLICY,
    IDEMPOTENCY_TENANT_TABLE,
    INTERNAL_SWEEP,
    MANIFEST,
    SWEEPER,
    TENANT_WALL,
    TENANT_WALL_NO_LINK,
    Manifest,
    TablePin,
)
from oaf_api.db.guard.migration_text import expected_functions, module_scripts

from .conftest import Install, admin

MIGRATION = "oaf/0004_internal_idempotency"

TENANT = IDEMPOTENCY_TENANT_TABLE
INSTALLATION = IDEMPOTENCY_INSTALLATION_TABLE
SWEEP = "oaf.sweep_internal_idempotency()"
BOTH = (TENANT, INSTALLATION)

TENANT_A = "00000000-0000-0000-0000-0000000000aa"
TENANT_B = "00000000-0000-0000-0000-0000000000bb"


def _run(conn: psycopg.Connection, statements: list[str]) -> None:
    for statement in statements:
        conn.execute(statement)  # type: ignore[arg-type]


def _findings(
    conn: Connection, manifest: Manifest = MANIFEST, phase: int = CURRENT_PHASE
) -> list[str]:
    try:
        return check(conn, manifest, phase=phase)
    finally:
        conn.rollback()


def _assert_reported(findings: list[str], *expected: str) -> None:
    for want in expected:
        assert any(want in f for f in findings), f"{want!r} not in {findings}"


def _plant_tenant_row(
    conn: psycopg.Connection, *, tenant: str, key: str, age_hours: int = 0
) -> None:
    """One row in the tenant table, ``age_hours`` old. As the superuser, which the wall does not
    apply to, so a row can be planted for any tenant."""
    conn.execute(
        f"INSERT INTO {TENANT} (tenant_id, service, operation, key, actor_id, request_hash, "
        "response_json, created_at) "
        "VALUES (%s, 'oaf-auth', '/internal/m03/v1/op', %s, 'usr_1', 'h', '{}'::jsonb, "
        "now() - make_interval(hours => %s))",
        (tenant, key, age_hours),
    )


def _plant(conn: psycopg.Connection, *, tenant: str, key: str, age_hours: int) -> None:
    """One row in **each** table under the same key. The no-tenant table is keyed on (service,
    operation, key) with no tenant, so each key is planted there once."""
    _plant_tenant_row(conn, tenant=tenant, key=key, age_hours=age_hours)
    conn.execute(
        f"INSERT INTO {INSTALLATION} (service, operation, key, request_hash, response_json, "
        "created_at) "
        "VALUES ('oaf-auth', '/internal/m03/v1/op', %s, 'h', '{}'::jsonb, "
        "now() - make_interval(hours => %s))",
        (key, age_hours),
    )


def _keys(conn: psycopg.Connection, table: str) -> set[str]:
    return {r[0] for r in conn.execute(f"SELECT key FROM {table}").fetchall()}  # type: ignore[arg-type]


# ------------------------------------------------------------------ the pins, against the kernel


def test_the_manifest_pins_what_the_kernel_expects_to_find() -> None:
    """The names and privileges are written out in the manifest; this is what ties them to the
    kernel, so a kernel rename fails here instead of quietly moving a pin."""
    entries = guard_entries(IDEMPOTENCY_SCHEMA, APP)
    assert entries.tenant_table == TENANT
    assert entries.installation_table == INSTALLATION
    assert entries.login == APP
    assert entries.login_privileges == LOGIN_PRIVILEGES == frozenset({"SELECT", "INSERT"})
    # The one policy expression, as Postgres 16 deparses it: the kernel's pin and ours are one
    # string, so the guard's table check and the kernel's adapter cannot disagree about the wall.
    assert entries.tenant_policy == TENANT_POLICY == TENANT_WALL
    # What the kernel's SQL creates is owed until ``oaf/0023_no_file_link_walls`` has run, which
    # adds the file_link refusal every tenant wall of this repository carries (oaf-api#391).
    pin = MANIFEST.tables[TENANT]
    assert pin.policy_before == TENANT_POLICY
    assert (pin.policy, pin.policy_by) == (TENANT_WALL_NO_LINK, "oaf/0023_no_file_link_walls")
    assert INSTALLATION in MANIFEST.global_tables
    assert TENANT not in MANIFEST.global_tables


def test_the_guards_own_parser_finds_the_sweep_in_the_migration_text() -> None:
    """The guard reads a definer's expected body from the migration's **string literals**, so a
    body built with an f-string is invisible to it and the pin would be unverifiable. This asserts
    the parser the guard uses really finds this one, and that it names both tables.
    """
    found = expected_functions(MIGRATION)
    assert found is not None, f"{MIGRATION} is not shipped"
    fn = found.get("oaf.sweep_internal_idempotency()")
    assert fn is not None, f"the guard's parser found only {sorted(found)}"
    assert fn.security_definer is True
    assert fn.language == "plpgsql"
    assert fn.volatility == "v"
    assert fn.proconfig == "search_path=pg_catalog"
    # The body it will compare against the catalog reaps both tables, by their pinned names.
    assert f"DELETE FROM {TENANT} WHERE created_at < cutoff;" in fn.body
    assert f"DELETE FROM {INSTALLATION} WHERE created_at < cutoff;" in fn.body
    assert "interval '24 hours'" in fn.body


def test_the_migration_is_in_the_oaf_chain_on_the_reviewed_parent() -> None:
    scripts = module_scripts("oaf")
    assert scripts is not None
    revision = MIGRATION.partition("/")[2]
    assert revision in scripts.revisions, f"shipped revisions: {sorted(scripts.revisions)}"
    assert scripts.revisions[revision][1] == ("0003_tenant_bound_values",)


# ------------------------------------------------------------------------- the catalog, as built


def test_both_tables_are_built_the_way_the_guard_requires(owner_conn: Connection) -> None:
    rows = {
        r.name: r
        for r in owner_conn.exec_driver_sql(
            "SELECT n.nspname || '.' || c.relname AS name, c.relrowsecurity AS rls, "
            "c.relforcerowsecurity AS forced, pg_get_userbyid(c.relowner) AS owner "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname || '.' || c.relname IN "
            f"('{TENANT}', '{INSTALLATION}')"
        ).all()
    }
    assert set(rows) == set(BOTH), f"both tables must exist, found {sorted(rows)}"
    # The tenant table is walled; the installation table has no tenant column to wall.
    assert (rows[TENANT].rls, rows[TENANT].forced) == (True, True)
    assert (rows[INSTALLATION].rls, rows[INSTALLATION].forced) == (False, False)

    policies = owner_conn.exec_driver_sql(
        "SELECT polname, pg_get_expr(polqual, polrelid) AS qual FROM pg_policy "
        f"WHERE polrelid = '{TENANT}'::regclass"
    ).all()
    assert len(policies) == 1
    assert policies[0].polname == TENANT_POLICY_NAME
    # The guard pins the name as well as the expression (oaf-api#235), and this table's policy is
    # named by the kernel's own SQL rather than by a migration here: a rename over there is this
    # assertion, not a guard finding on a live database.
    assert MANIFEST.tables[TENANT].policy_name == TENANT_POLICY_NAME
    assert (
        owner_conn.exec_driver_sql(
            f"SELECT count(*) FROM pg_policy WHERE polrelid = '{INSTALLATION}'::regclass"
        ).scalar_one()
        == 0
    )


def test_the_definer_is_owned_by_a_role_that_bypasses_the_wall(owner_conn: Connection) -> None:
    """The point of the whole design: the sweep's owner must bypass row-level security, or the
    tenant table is never reaped. Asserted on the live catalog, not on the manifest."""
    row = owner_conn.exec_driver_sql(
        "SELECT pg_get_userbyid(p.proowner) AS owner, r.rolbypassrls AS bypasses, "
        "r.rolcanlogin AS can_login "
        "FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner "
        f"WHERE p.oid = '{SWEEP}'::regprocedure"
    ).one()
    assert row.owner == INTERNAL_SWEEP
    assert row.bypasses is True, "the sweep owner must bypass the tenant wall"
    assert row.can_login is False, "the sweep owner is not a login"


@pytest.fixture
def undo_cluster() -> Iterator[list[str]]:
    """Cluster-wide statements to run once the test's database is gone (set up first, torn down
    last). Roles are per cluster, not per database, so a planted one outlives ``fresh_db``."""
    statements: list[str] = []
    yield statements
    with admin() as c:
        for statement in statements:
            c.execute(statement)  # type: ignore[arg-type]


def _granted(conn: Connection, table: str) -> dict[str, set[str]]:
    """Every privilege **granted** on ``table`` or on any of its columns, by grantee.

    Read from the catalog, not from ``information_schema.role_table_grants``: that view shows only
    rows whose grantor or grantee is a *currently enabled* role, so what it returns depends on who
    is asking. The catalog does not, and it is the instrument ``db/guard/check.py`` reads for
    definer grants.

    **Both ACLs.** A table grant lives in ``pg_class.relacl`` and a column grant in
    ``pg_attribute.attacl``, and they are separate: ``GRANT SELECT (response_json) ON … TO
    oaf_sweeper`` puts nothing in ``relacl`` at all. Measured — with only ``relacl`` read, the
    runner could ``SELECT response_json`` and this reader said it held nothing, so invariant 7 was
    broken and invisible. A column privilege is reported under its own name, so one column is
    enough to count as holding it.

    The table's owner is left out: it created the table, so the catalog carries its implicit rights
    and no grant can take them away. ``PUBLIC`` appears under that name.
    """
    rows = conn.exec_driver_sql(
        "SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END "
        "AS grantee, a.privilege_type AS privilege "
        "FROM pg_class c, aclexplode(c.relacl) a "
        f"WHERE c.oid = '{table}'::regclass AND a.grantee <> c.relowner "
        "UNION "
        "SELECT CASE WHEN x.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(x.grantee) END "
        "AS grantee, x.privilege_type AS privilege "
        "FROM pg_attribute att "
        "JOIN pg_class pc ON pc.oid = att.attrelid, aclexplode(att.attacl) x "
        f"WHERE att.attrelid = '{table}'::regclass AND x.grantee <> pc.relowner"
    ).all()
    out: dict[str, set[str]] = {}
    for row in rows:
        out.setdefault(row.grantee, set()).add(row.privilege)
    return out


# Exactly who may hold anything on either table, and exactly what. A closed set rather than a list
# of forbidden verbs: an extra grantee fails this, where enumerating UPDATE/DELETE/TRUNCATE would
# let `GRANT SELECT, INSERT TO somebody_else` through.
ALLOWED_GRANTS: dict[str, set[str]] = {
    APP: set(LOGIN_PRIVILEGES),  # the service login: SELECT and INSERT
    INTERNAL_SWEEP: {"SELECT", "DELETE"},  # the sweep owner, for its definer's body
}


def _assert_grants_are_exactly_pinned(conn: Connection, table: str) -> None:
    """Raise ``AssertionError`` unless ``table``'s grants are exactly ``ALLOWED_GRANTS``.

    Shared by the pass test and its negative control, so the control exercises **these**
    assertions rather than only proving that ``_granted`` can see its own planted grant.
    """
    owner = conn.exec_driver_sql(
        f"SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = '{table}'::regclass"
    ).scalar_one()
    assert owner == "oaf_owner", f"{table}: owned by {owner}"
    held_by = _granted(conn, table)
    assert held_by == ALLOWED_GRANTS, (
        f"{table}: grants are {dict(sorted((k, sorted(v)) for k, v in held_by.items()))}, "
        f"pinned {dict(sorted((k, sorted(v)) for k, v in ALLOWED_GRANTS.items()))}"
    )
    # Said again by name, so a failure reads as the invariant it breaks rather than as a set diff.
    by_privilege: dict[str, set[str]] = {}
    for who, privileges in held_by.items():
        for privilege in privileges:
            by_privilege.setdefault(privilege, set()).add(who)
    assert by_privilege.get("UPDATE", set()) == set(), f"{table}: UPDATE granted to nobody"
    assert by_privilege.get("TRUNCATE", set()) == set(), f"{table}: TRUNCATE granted to nobody"
    assert by_privilege.get("DELETE", set()) == {INTERNAL_SWEEP}, f"{table}: only the sweep owner"
    assert SWEEPER not in held_by, f"{table}: {SWEEPER} holds nothing; rows leave via the definer"
    assert "PUBLIC" not in held_by, f"{table}: no PUBLIC grant"


def test_only_the_service_login_may_read_or_write_the_tables(owner_conn: Connection) -> None:
    """What is granted on the two tables, and to whom — a closed set.

    ``oaf_app`` exactly SELECT and INSERT; the sweep owner SELECT and DELETE, which its definer's
    body needs and which is the one DELETE invariant 8 allows; **and nobody else anything**, so an
    extra role with a read is a failure and not an omission.

    ``test_the_privilege_assertions_fire_on_a_planted_grant`` is this test's negative control, and
    it calls the same helper.
    """
    for table in BOTH:
        _assert_grants_are_exactly_pinned(owner_conn, table)


# Each forbidden grant, and whether it lands in the table ACL or a column ACL. The column ones are
# the interesting half: they are invisible to pg_class.relacl, and one of them let the runner read
# a stored response while a relacl-only reader reported it holding nothing.
PLANTED_GRANTS = [
    ("sweeper-select", f"GRANT SELECT ON {{t}} TO {SWEEPER}"),
    ("sweeper-delete", f"GRANT DELETE ON {{t}} TO {SWEEPER}"),
    ("app-update", f"GRANT UPDATE ON {{t}} TO {APP}"),
    ("app-truncate", f"GRANT TRUNCATE ON {{t}} TO {APP}"),
    ("public-select", "GRANT SELECT ON {t} TO PUBLIC"),
    ("outsider-delete", "GRANT DELETE ON {t} TO {role}"),
    # An extra grantee holding only a read: rejected by the closed set, not by a forbidden verb.
    ("outsider-select", "GRANT SELECT ON {t} TO {role}"),
    ("outsider-insert", "GRANT INSERT ON {t} TO {role}"),
    # Column grants: nothing of these appears in pg_class.relacl.
    ("sweeper-select-column", f"GRANT SELECT (response_json) ON {{t}} TO {SWEEPER}"),
    ("app-update-column", f"GRANT UPDATE (response_json) ON {{t}} TO {APP}"),
    ("outsider-select-column", "GRANT SELECT (key) ON {t} TO {role}"),
]


@pytest.mark.parametrize("name,grant", PLANTED_GRANTS, ids=[n for n, _ in PLANTED_GRANTS])
def test_the_privilege_assertions_fire_on_a_planted_grant(
    name: str,
    grant: str,
    superuser: psycopg.Connection,
    owner_conn: Connection,
    undo_cluster: list[str],
) -> None:
    """The control for the test above. An assertion that cannot fail proves nothing, so each
    forbidden grant is planted and ``_assert_grants_are_exactly_pinned`` **must** raise.

    Planted by the superuser, which is how one of these really appears — an operator at a psql
    prompt. Postgres attributes a superuser's grant to the table's owner, which is exactly why the
    reader must not depend on who is asking.

    The outside role is named per test and dropped by ``undo_cluster`` after the database is gone;
    roles are cluster-wide, so a fixed name would collide between parametrisations and runs.
    """
    role = f"t5_outsider_{uuid.uuid4().hex[:8]}"
    undo_cluster.append(f"DROP ROLE IF EXISTS {role}")
    _run(superuser, [f"CREATE ROLE {role} NOLOGIN"])
    statements = [grant.format(t=table, role=role) for table in BOTH]
    revokes = [
        s.replace("GRANT", "REVOKE", 1).replace(" TO ", " FROM ") for s in reversed(statements)
    ]
    try:
        # Clean first: the control is only meaningful if the pass assertions hold before it plants.
        for table in BOTH:
            _assert_grants_are_exactly_pinned(owner_conn, table)
        for statement in statements:
            _run(superuser, [statement])
        owner_conn.rollback()  # a fresh snapshot: the grants committed outside this transaction
        for table in BOTH:
            with pytest.raises(AssertionError):
                _assert_grants_are_exactly_pinned(owner_conn, table)
    finally:
        # Always, so a failed assertion above cannot strand a grant and make DROP ROLE fail.
        _run(superuser, revokes)
        owner_conn.rollback()
    for table in BOTH:
        _assert_grants_are_exactly_pinned(owner_conn, table)


# ------------------------------------------------------------- the guard, green and red (control)


def test_guard_is_green_with_both_tables(owner_conn: Connection) -> None:
    assert check(owner_conn, MANIFEST, phase=CURRENT_PHASE) == []


def test_guard_fails_when_the_tenant_policy_is_dropped(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """The control the issue names. The green above and this red are the same guard on the same
    database, one statement apart."""
    _run(superuser, [f"DROP POLICY {TENANT_POLICY_NAME} ON {TENANT}"])
    findings = _findings(owner_conn)
    assert findings != []
    _assert_reported(findings, f"{TENANT}: 0 policies [] (pinned [{TENANT_POLICY_NAME!r}])")


def test_guard_fails_when_force_row_level_security_is_taken_off(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    _run(superuser, [f"ALTER TABLE {TENANT} NO FORCE ROW LEVEL SECURITY"])
    _assert_reported(
        _findings(owner_conn), f"{TENANT}: row level security enabled=True forced=False"
    )


def test_guard_fails_on_a_second_policy(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    _run(superuser, [f"CREATE POLICY debug_open ON {TENANT} USING (true)"])
    _assert_reported(_findings(owner_conn), f"{TENANT}: 2 policies")


def test_guard_fails_when_the_definer_loses_its_bypassing_owner(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """Handing the sweep to ``oaf_owner`` is exactly the silent break this design avoids, so the
    guard must refuse it rather than leave a sweep that reaps nothing."""
    _run(superuser, [f"ALTER FUNCTION {SWEEP} OWNER TO oaf_owner"])
    _assert_reported(_findings(owner_conn), f"definer {SWEEP}: owner oaf_owner")


# ----------------------------------------------------------- the runner: both halves of the claim


def test_the_runner_can_run_the_definer_and_cannot_read_either_table(
    superuser: psycopg.Connection,
) -> None:
    """Reached with ``SET ROLE``, which enforces its privileges exactly as a login would; the same
    claims through the real ``oaf_sweeper`` login are in ``test_sweeper_role``."""
    _run(superuser, [f"SET ROLE {SWEEPER}"])
    try:
        who = superuser.execute("SELECT current_user").fetchone()
        assert who is not None and who[0] == SWEEPER  # the control is acting as the runner

        # Half one: it can run the sweep.
        ran = superuser.execute(f"SELECT {SWEEP}").fetchone()  # type: ignore[arg-type]
        assert ran is not None and isinstance(ran[0], int)

        # Half two: it cannot reach either table, by any verb.
        for table in BOTH:
            for statement in (
                f"SELECT count(*) FROM {table}",
                f"DELETE FROM {table}",
            ):
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    superuser.execute(statement)  # type: ignore[arg-type]
    finally:
        _run(superuser, ["RESET ROLE"])


def test_the_sweep_reaps_both_tables_past_24_hours_and_keeps_what_is_younger(
    superuser: psycopg.Connection,
) -> None:
    _plant(superuser, tenant=TENANT_A, key="old-a", age_hours=25)
    _plant(superuser, tenant=TENANT_B, key="old-b", age_hours=48)
    _plant(superuser, tenant=TENANT_A, key="young", age_hours=1)
    for table in BOTH:
        assert _keys(superuser, table) == {"old-a", "old-b", "young"}

    _run(superuser, [f"SET ROLE {SWEEPER}"])
    try:
        row = superuser.execute(f"SELECT {SWEEP}").fetchone()  # type: ignore[arg-type]
    finally:
        _run(superuser, ["RESET ROLE"])
    assert row is not None
    # Two tables, two aged rows each. The count is the definer's own claim; the rows below are
    # the fact, read back as the superuser, which the wall does not hide anything from.
    assert row[0] == 4

    for table in BOTH:
        assert _keys(superuser, table) == {"young"}, f"{table} was not swept"


def test_a_definer_owned_by_oaf_owner_reaps_nothing_from_the_tenant_table(
    superuser: psycopg.Connection,
) -> None:
    """The measurement the owner choice rests on. A twin of the sweep owned by ``oaf_owner``
    returns success and leaves every tenant row in place, because ``FORCE`` row-level security
    binds the table's owner and the sweep carries no tenant credential.

    If this test ever fails, the real definer no longer needs its bypassing owner — read the
    catalog before relaxing anything.
    """
    _plant(superuser, tenant=TENANT_A, key="old-a", age_hours=25)
    _run(
        superuser,
        [
            "SET ROLE oaf_owner",
            """CREATE FUNCTION oaf.t5_sweep_as_owner() RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  removed bigint := 0;
  went bigint;
BEGIN
  DELETE FROM oaf.oaf_internal_idempotency WHERE created_at < now() - interval '24 hours';
  GET DIAGNOSTICS went = ROW_COUNT;
  removed := removed + went;
  DELETE FROM oaf.oaf_internal_idempotency_installation
   WHERE created_at < now() - interval '24 hours';
  GET DIAGNOSTICS went = ROW_COUNT;
  removed := removed + went;
  RETURN removed;
END
$$""",
            "RESET ROLE",
        ],
    )
    try:
        # oaf.current_tenant() is NULL here, so the wall matches no row in the tenant table.
        assert superuser.execute("SELECT oaf.current_tenant()").fetchone() == (None,)
        ran = superuser.execute("SELECT oaf.t5_sweep_as_owner()").fetchone()
        assert ran is not None
        # It reports success and reaped only the unwalled table: the tenant row survived.
        assert ran[0] == 1
        assert _keys(superuser, TENANT) == {"old-a"}
        assert _keys(superuser, INSTALLATION) == set()

        # The real definer, same rows, same call, reaps the tenant row the twin could not.
        _run(superuser, [f"SET ROLE {SWEEPER}"])
        try:
            real = superuser.execute(f"SELECT {SWEEP}").fetchone()  # type: ignore[arg-type]
        finally:
            _run(superuser, ["RESET ROLE"])
        assert real is not None and real[0] == 1
        assert _keys(superuser, TENANT) == set()
    finally:
        _run(superuser, ["DROP FUNCTION IF EXISTS oaf.t5_sweep_as_owner()"])


def test_a_stored_response_never_crosses_a_tenant_at_the_database_layer(
    install: Install, fresh_db: str, superuser: psycopg.Connection
) -> None:
    """The wall itself, under the service login rather than the superuser: with tenant A's
    credential bound, tenant B's row is not visible even though the key is the same."""
    _plant_tenant_row(superuser, tenant=TENANT_A, key="shared")
    _plant_tenant_row(superuser, tenant=TENANT_B, key="shared")
    # Both rows really are there, so a single row below is the wall and not a missing insert.
    assert superuser.execute(f"SELECT count(*) FROM {TENANT}").fetchone() == (2,)
    hash_a = "a" * 64
    superuser.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id) "
        "VALUES (%s, %s, 'session', gen_random_uuid())",
        (hash_a, TENANT_A),
    )
    app = psycopg.connect(install.url(APP, fresh_db))
    try:
        with app.transaction():
            app.execute(
                "SELECT set_config('app.credential_hash', %s, true), "
                "set_config('app.tenant_id', %s, true)",
                (hash_a, TENANT_A),
            )
            rows = app.execute(
                f"SELECT tenant_id::text FROM {TENANT} WHERE key = 'shared'"
            ).fetchall()
        assert [r[0] for r in rows] == [TENANT_A], "the wall let another tenant's row through"
    finally:
        app.close()


def test_both_pins_name_this_migration_and_nothing_wider() -> None:
    """The pinned metadata itself. This reads the manifest only — it says nothing about any
    database, which is why ``test_guard_reports_the_tables_present_before_their_migration`` below
    exercises the delivery gate against a real one."""
    assert MANIFEST.tables[TENANT].migration == MIGRATION
    pin = next(p for p in MANIFEST.definers if p.signature == SWEEP)
    assert pin.migration == MIGRATION
    assert pin.phase == 1
    assert pin.executable_by == frozenset({SWEEPER})
    assert pin.owner == INTERNAL_SWEEP
    assert pin.volatility == "v"
    assert pin.proconfig == "search_path=pg_catalog"


def test_guard_reports_the_tables_present_before_their_migration(owner_conn: Connection) -> None:
    """The delivery gate, exercised rather than asserted from the manifest.

    **What carries a migration-gated pin: the tenant table and the definer, and only those.** The
    installation table is on ``GLOBAL_TABLES``, which is a bare set of names with no migration
    metadata, so the guard has nothing to gate it on and its early presence is *not* checked. That
    is a limit of the allowlist rather than of this change — a global table has no policy to pin —
    and it is recorded as a follow-up rather than worked around here.

    Point the two real pins at a revision this database has **not** applied and the guard must say
    both are present too early; that is what stops a half-migrated database passing. The clean
    manifest is green on the same connection, so the finding comes from the changed pin and not
    from the database.
    """
    assert check(owner_conn, MANIFEST, phase=CURRENT_PHASE) == []
    unapplied = "oaf/9999_not_applied"
    moved = dataclasses.replace(
        MANIFEST,
        tables={
            **MANIFEST.tables,
            TENANT: TablePin(policy=TENANT_WALL, migration=unapplied),
        },
        definers=tuple(
            dataclasses.replace(p, migration=unapplied) if p.signature == SWEEP else p
            for p in MANIFEST.definers
        ),
    )
    findings = _findings(owner_conn, moved)
    _assert_reported(
        findings,
        f"{TENANT}: present before its migration has run",
        f"definer {SWEEP}: present before its migration {unapplied} has run",
    )


def test_the_runner_is_pinned_as_a_login_with_no_bypass() -> None:
    """A login since oaf-api#24, with its own password file; nothing else changed."""
    pin = next(r for r in MANIFEST.roles if r.name == SWEEPER)
    assert pin.login is True
    assert pin.bypassrls is False
    assert pin.superuser is False
    assert pin.member_of == frozenset()
    assert pin.password_file is True
    assert pin.phase == 1

    owner = next(r for r in MANIFEST.roles if r.name == INTERNAL_SWEEP)
    assert (owner.login, owner.bypassrls, owner.phase) == (False, True, 1)
    assert owner.member_of == frozenset()


def test_m09_orchestrators_idempotency_pins_match_what_the_kernel_creates() -> None:
    """The same tie for the pair oaf-orchestrator's 0001 creates in its own schema.

    The manifest writes the names out for ``m09_orchestrator``; the kernel's entries for that
    schema are the source, so a rename over there fails here and not on a live database.
    """
    entries = guard_entries("m09_orchestrator", APP)
    pin = MANIFEST.tables[entries.tenant_table]
    # What the kernel's SQL creates is owed until oaf-orchestrator's 0003g has run, which adds the
    # file_link refusal to every M9 wall (oaf-orchestrator#43), as oaf/0023 does here.
    assert pin.policy_before == entries.tenant_policy == TENANT_WALL
    assert (pin.policy, pin.policy_by) == (
        TENANT_WALL_NO_LINK,
        "m09_orchestrator/0003g_no_file_link_walls",
    )
    assert pin.policy_name == IDEMPOTENCY_TENANT_POLICY == TENANT_POLICY_NAME
    assert pin.migration == "m09_orchestrator/0001_runs_and_events"
    assert entries.installation_table in MANIFEST.global_tables
    assert entries.installation_table not in MANIFEST.tables
    assert entries.tenant_table not in MANIFEST.global_tables
