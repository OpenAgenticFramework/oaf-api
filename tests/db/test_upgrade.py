# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Upgrades, not installs: a database left at an earlier revision, then the real migrate step.

Every other database in this suite reaches head in **one** ``migrate_cli`` run, or is copied from
the template that did (oaf-api#194, measured). That cannot see a defect whose statements are right
but whose *order across chains* is wrong on a database that already holds the earlier objects —
the shape of the A46 defect on oaf-api#191: correct on a fresh database, broken on an upgraded one.

So each case here builds the database an operator really has at a starting point, then runs
**the same ``migrate_cli`` a fresh install uses** — the ``oaf-migrate`` script for every shipped
module in order, as the ``oaf_owner`` login, every statement, the guard after every module's pass.
Nothing is filtered and nothing is run as the superuser.

**The supported upgrade range: from any release of this repository that ships migrations, to
head.** Today: ``v0.1.0``, ``v0.2.0``, ``v0.7.3``. ``v0.0.1`` shipped no migrations, so upgrading
from it is a fresh install and is what the rest of the suite already covers. "Any release" rather
than "the previous release" because an operator chooses when to upgrade, and a skipped release is
ordinary; the cost is one migrate run per release (seconds), which is affordable until it is not,
and that day the range is a product decision to make again, not a list to trim quietly. **When a
release is cut, add its heads to ``UPGRADE_FROM``.**

Unreleased states are not promised. One is covered anyway, by name: ``main`` before oaf-api#193
(``9d8422c``), the state the A46 defect needed — A46 present, ``oaf/0009`` not yet run. It is the
regression case for that defect, and the only start point here where the conditional grant in
``oaf/0009`` actually runs, so it is what proves that grant is load-bearing on an upgrade.

The starting database is built by running the real ``oaf-migrate`` over a copy of each module's
package cut down to the revisions that existed then. That reproduces the earlier state only
because a released revision is never edited afterwards (checked: no revision file has changed
since any start point; only new ones were added). The earlier run is made with ``--no-guard``:
that release ran **its own** guard at the time, and this checkout's guard describes this
checkout's pins, which is exactly the mismatch the forward run must survive and the earlier one
cannot be asked to.
"""

import asyncio
import os
import shutil
import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
from oaf_kernel.db import create_engine
from oaf_kernel.ids import from_uuid
from psycopg import sql
from sqlalchemy.engine import Connection

from oaf_api.db.bootstrap import apply_database_grants, ensure_extensions, roster
from oaf_api.db.guard.check import check
from oaf_api.db.guard.manifest import CURRENT_PHASE, M09_DEFINER, MANIFEST, ROLES
from oaf_api.db.guard.migration_text import module_scripts
from oaf_api.m06_agents.robot_backfill import resolve_robots
from oaf_api.m06_agents.robot_key import robot_key
from tests.dbsupport import TEMPLATE_DB, Install, admin, migrate_cli, sa_engine, shipped_modules

# Each module's heads at a start point. A module absent here had shipped no migrations then.
UPGRADE_FROM: dict[str, dict[str, set[str]]] = {
    "v0.1.0": {
        "oaf": {"0009_egress_writer_grants"},
        "m01_identity": {"0008_egress_writer_grants"},
        "m18_files": {"0001_tombstones"},
        "m02_tenancy": {"0010_worker_schema_usage"},
        "m03_vault": {"0006_provider_key_purpose"},
        "m13_observability": {"0001_audit_and_email"},
        "m12_outside_doors": {"0001_rate_limit_counters"},
    },
    # Added by oaf-api#252, which replaces A78 (shipped in both releases) in place. Heads read from
    # the v0.2.0 tag's revision graph; no revision file has changed since it, only new ones added.
    "v0.2.0": {
        "oaf": {"0010_profile_grants"},
        "m01_identity": {"0010_signup_and_password_login"},
        "m18_files": {"0002_purge_for_refuses_self"},
        "m02_tenancy": {"0013_deletion_lock"},
        "m03_vault": {"0008_signup_key_lock"},
        "m13_observability": {"0001_audit_and_email"},
        "m12_outside_doors": {"0001_rate_limit_counters"},
    },
    # The previous release, and the glue release gate's upgrade start (oaf-api#401). Heads read
    # from the v0.7.3 commit's (0701666) revision graph; no revision file has changed since it.
    "v0.7.3": {
        "oaf": {"0020_event_job_completion"},
        "m01_identity": {"0024_commit_safe_outbox"},
        "m02_tenancy": {"0021_restored_buyer"},
        "m03_vault": {"0016_installation_key_holders"},
        "m04_providers": {"0003_delegation_read_only"},
        "m05_tools": {"0001_connections"},
        "m06_agents": {"0002_threads"},
        "m12_outside_doors": {"0001_rate_limit_counters"},
        "m13_observability": {"0003_smtp_settings"},
        "m17_setup": {"0004_first_boot_records_step_one"},
        "m18_files": {"0002_purge_for_refuses_self"},
    },
    "main-before-193": {
        "oaf": {"0008_event_job_schema_usage"},
        "m01_identity": {"0007_job_owner_operator_check"},
        "m18_files": {"0001_tombstones"},
        "m02_tenancy": {"0010_worker_schema_usage"},
        "m03_vault": {"0006_provider_key_purpose"},
        "m13_observability": {"0001_audit_and_email"},
        "m12_outside_doors": {"0001_rate_limit_counters"},
    },
    # ``main`` (0ee7172) before oaf-api#145 and #146 narrowed what the roles bypassing the wall may
    # read, module by module. The guard runs after each module's pass, so this is the case that
    # meets a later module's tables still at the wider grant.
    "main-before-145": {
        "oaf": {"0033_watcher_poll_row_grant"},
        "m01_identity": {"0053_two_factor_required_since"},
        "m18_files": {"0011_run_file_grants"},
        "m02_tenancy": {"0033_operator_ws_directory"},
        "m03_vault": {"0026_chat_adapter_purpose"},
        "m13_observability": {"0015_alert_jobs"},
        "m04_providers": {"0008_outbox_subject_ids"},
        "m05_tools": {"0029_serpapi_yt2txt"},
        "m06_agents": {"0022_trigger_move_pending"},
        "m15_assistant": {"0010_discarded_conversations"},
        "m08_workflows": {"0013_trigger_move_pending"},
        "m12_outside_doors": {"0004_expression_preview_scopes"},
        "m17_setup": {"0006_upgrade_registers_tokens"},
    },
    # The release before oaf-api#20 replaced six revoking definers in place. Heads read from the
    # v2026.12.42 commit's (2f0c5e4) revision graph.
    "v2026.12.42": {
        "oaf": {"0034_narrow_sweep_reads"},
        "m01_identity": {"0054_narrow_bypass_reads"},
        "m18_files": {"0012_narrow_bypass_reads"},
        "m02_tenancy": {"0034_narrow_bypass_reads"},
        "m03_vault": {"0027_narrow_bypass_reads"},
        "m13_observability": {"0016_narrow_bypass_reads"},
        "m04_providers": {"0009_narrow_bypass_reads"},
        "m05_tools": {"0030_narrow_bypass_reads"},
        "m06_agents": {"0023_narrow_bypass_reads"},
        "m15_assistant": {"0011_narrow_bypass_reads"},
        "m08_workflows": {"0014_narrow_bypass_reads"},
        "m12_outside_doors": {"0005_narrow_bypass_reads"},
        "m17_setup": {"0006_upgrade_registers_tokens"},
    },
}


def _sorted(array: str, null: str = "'{(default)}'") -> str:
    """``array`` sorted, as SQL; a NULL one (the default privileges) kept distinct from empty."""
    # Not coalesce: ARRAY() over no rows is '{}', never NULL, so a coalesce would never fire.
    return (
        f"CASE WHEN {array} IS NULL THEN {null}::text[] "
        f"ELSE ARRAY(SELECT x::text FROM unnest({array}) x ORDER BY 1) END"
    )


# What has to match between an upgraded database and a fresh install. Each list is sorted: an
# ACL's order is the order its grants were made, which an upgrade legitimately changes. Privileges
# carry their grantor, so a grant made by a different role on the upgrade path is a difference
# here even when the guard, which reads grantees, would not see it.
_SNAPSHOT = {
    "schemas": f"""
        SELECT n.nspname, pg_get_userbyid(n.nspowner), {_sorted("n.nspacl")}
        FROM pg_namespace n
        WHERE n.nspname = 'oaf' OR n.nspname ~ '^m[0-9]{{2}}_'
        ORDER BY 1""",
    "relations": f"""
        SELECT n.nspname, c.relname, c.relkind, pg_get_userbyid(c.relowner),
               {_sorted("c.relacl")}, c.relrowsecurity, c.relforcerowsecurity
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE (n.nspname = 'oaf' OR n.nspname ~ '^m[0-9]{{2}}_')
          AND c.relname <> 'alembic_version'
        ORDER BY 1, 2""",
    "columns": f"""
        SELECT n.nspname, c.relname, a.attname, format_type(a.atttypid, a.atttypmod),
               a.attnotnull, {_sorted("a.attacl")}
        FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE (n.nspname = 'oaf' OR n.nspname ~ '^m[0-9]{{2}}_')
          AND a.attnum > 0 AND NOT a.attisdropped AND c.relname <> 'alembic_version'
        ORDER BY 1, 2, 3""",
    "functions": f"""
        SELECT p.oid::regprocedure::text, pg_get_userbyid(p.proowner), p.prosecdef,
               p.provolatile, {_sorted("p.proconfig", "'{}'")}, {_sorted("p.proacl")},
               md5(p.prosrc)
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'oaf' OR n.nspname ~ '^m[0-9]{{2}}_'
        ORDER BY 1""",
    "policies": f"""
        SELECT schemaname, tablename, policyname, permissive, {_sorted("roles", "'{}'")}, cmd,
               coalesce(qual, ''), coalesce(with_check, '')
        FROM pg_policies
        WHERE schemaname = 'oaf' OR schemaname ~ '^m[0-9]{{2}}_'
        ORDER BY 1, 2, 3""",
}

# The roles the migrate login can **use** -- a membership with SET or INHERIT -- as opposed to
# the ADMIN OPTION it holds so it can grant them. A migration that grants itself one for a moment
# must take it back; one left behind is a privilege that outlives the migration. Cluster-wide.
_USABLE_BY_OWNER = """
    SELECT r.rolname FROM pg_auth_members a
    JOIN pg_roles r ON r.oid = a.roleid JOIN pg_roles m ON m.oid = a.member
    WHERE m.rolname = 'oaf_owner' AND (a.set_option OR a.inherit_option)
    ORDER BY 1"""
OWNER_MAY_USE = next(r for r in ROLES if r.name == "oaf_owner").member_of


def _snapshot(database: str) -> dict[str, list[tuple[object, ...]]]:
    with admin(database) as c:
        return {name: c.execute(query).fetchall() for name, query in _SNAPSHOT.items()}


def _usable_by_owner() -> set[str]:
    with admin() as c:
        return {r[0] for r in c.execute(_USABLE_BY_OWNER).fetchall()}


def _heads(database: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    with admin(database) as c:
        for module in shipped_modules():
            if c.execute("SELECT to_regclass(%s)", (f"{module}.alembic_version",)).fetchone()[0]:
                out[module] = {
                    r[0]
                    for r in c.execute(
                        sql.SQL("SELECT version_num FROM {}.alembic_version").format(
                            sql.Identifier(module)
                        )
                    ).fetchall()
                }
    return out


def _current_heads() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for module in shipped_modules():
        scripts = module_scripts(module)
        assert scripts is not None
        parents = {p for _, ps in scripts.revisions.values() for p in ps}
        out[module] = set(scripts.revisions) - parents
    return out


def _ancestry(module: str, heads: set[str]) -> set[str]:
    """``heads`` and every revision below them, from this checkout's own scripts."""
    scripts = module_scripts(module)
    assert scripts is not None
    missing = heads - set(scripts.revisions)
    assert not missing, f"{module}: start point names revisions this checkout lacks: {missing}"
    seen: set[str] = set()
    stack = list(heads)
    while stack:
        rev = stack.pop()
        if rev not in seen:
            seen.add(rev)
            stack.extend(scripts.revisions[rev][1])
    return seen


def _cut_packages(root: Path, start: dict[str, set[str]]) -> dict[str, str]:
    """A package per module holding only the revisions up to ``start``; module -> package name."""
    packages: dict[str, str] = {}
    for module, heads in start.items():
        scripts = module_scripts(module)
        assert scripts is not None
        name = f"_upgrade_from_{module}"
        versions = root / name / "versions"
        versions.mkdir(parents=True)
        (root / name / "__init__.py").write_text("")
        for rev in _ancestry(module, heads):
            path = scripts.revisions[rev][0]
            shutil.copy(path, versions / path.name)
        packages[module] = name
    return packages


def _migrate_to(install: Install, database: str, start: dict[str, set[str]], root: Path) -> None:
    """The real ``oaf-migrate``, as ``oaf_owner``, over packages cut down to ``start``."""
    packages = _cut_packages(root, start)
    script = Path(sys.executable).parent / "oaf-migrate"
    env = {k: v for k, v in os.environ.items() if k != "OAF_DATABASE_URL"}
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(root), env.get("PYTHONPATH")]))
    for module in shipped_modules():
        if module not in packages:
            continue
        result = subprocess.run(
            [
                str(script),
                "upgrade",
                "--module",
                module,
                "--migrations",
                packages[module],
                "--database-url",
                install.url("oaf_owner", database),
                "--lock-wait",
                "30s",
                "--no-guard",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        assert result.returncode == 0, f"building the start point at {module}:\n{result.stderr}"


@pytest.fixture
def empty_db(install: Install) -> Iterator[str]:
    """A database as bootstrap leaves it, before any migration: the start of every upgrade."""
    install.ensure()
    name = f"t5_{uuid.uuid4().hex[:12]}"
    with admin() as c:
        c.execute(
            sql.SQL("CREATE DATABASE {} TEMPLATE template0 OWNER oaf_maint").format(
                sql.Identifier(name)
            )
        )
    with admin(name) as c:
        apply_database_grants(c, name, roster())
        ensure_extensions(c)
    yield name
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))
    # Roles are cluster-wide: a failed upgrade that left a membership would fail every later test
    # for a reason that is not theirs. Rebuild the install for the next one instead.
    if _usable_by_owner() != OWNER_MAY_USE:
        install.teardown()


def test_the_start_points_are_behind_head() -> None:
    """A start point at head would make its upgrade case a second fresh install, silently."""
    head = _current_heads()
    for label, start in UPGRADE_FROM.items():
        assert any(start.get(m) != head[m] for m in head), f"{label} is already at head"
        for module, heads in start.items():
            _ancestry(module, heads)  # names only revisions this checkout ships


@pytest.mark.parametrize("label", sorted(UPGRADE_FROM))
def test_an_upgraded_database_passes_the_guard_and_matches_a_fresh_install(
    install: Install, empty_db: str, tmp_path: Path, label: str
) -> None:
    start = UPGRADE_FROM[label]
    _migrate_to(install, empty_db, start, tmp_path)
    assert _heads(empty_db) == start, "the start point was not built where it claims"

    # The forward run: exactly what a fresh install runs, the guard after every module's pass.
    result = migrate_cli(install.url("oaf_owner", empty_db))
    # Read before the run's own verdict, so this holds on its own and not only behind the guard's
    # member_of pin: no momentary membership outlives the run, whether or not the run succeeded.
    assert _usable_by_owner() == OWNER_MAY_USE, "a momentary membership was not revoked"
    assert result.returncode == 0, f"upgrading from {label} failed:\n{result.stderr}"
    assert _heads(empty_db) == _current_heads()

    engine = sa_engine(install.url("oaf_owner", empty_db))
    try:
        with engine.connect() as conn:
            assert check(conn, MANIFEST, phase=CURRENT_PHASE) == []
    finally:
        engine.dispose()

    # And the upgraded database is the fresh one: every owner, privilege (with its grantor),
    # function body, column and policy the same.
    upgraded, fresh = _snapshot(empty_db), _snapshot(TEMPLATE_DB)
    for part in _SNAPSHOT:
        assert fresh[part], f"{part}: nothing read from the fresh install, so nothing compared"
        assert upgraded[part] == fresh[part], f"{part} differ from a fresh install after {label}"


def test_a_two_factor_policy_already_on_starts_its_grace_at_the_upgrade(
    install: Install, empty_db: str, tmp_path: Path
) -> None:
    """oaf-api#91. A workspace already requiring two-factor when ``m01_identity/0053`` runs gets a
    start time, so the members signed in at the upgrade are held at their next login and not cut
    off at once. Run as the migrate login over a row that was there before: the table forces the
    tenant wall on its owner too, so a backfill that leaves the wall up changes no row and
    succeeds. A policy that is off gets none, and the wall is forced again afterwards."""
    start = {**_current_heads(), "m01_identity": {"0052_invitation_email_id"}}
    _migrate_to(install, empty_db, start, tmp_path)
    on, off = uuid.uuid4(), uuid.uuid4()
    with admin(empty_db) as c:
        for tenant, required in ((on, True), (off, False)):
            c.execute(
                "INSERT INTO m01_identity.tenant_auth_policy (tenant_id, require_two_factor) "
                "VALUES (%s, %s)",
                (tenant, required),
            )

    result = migrate_cli(install.url("oaf_owner", empty_db))

    assert result.returncode == 0, result.stderr
    with admin(empty_db) as c:
        started = dict(
            c.execute(
                "SELECT tenant_id, require_two_factor_since IS NOT NULL "
                "FROM m01_identity.tenant_auth_policy"
            ).fetchall()
        )
        forced = c.execute(
            "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class "
            "WHERE oid = 'm01_identity.tenant_auth_policy'::regclass"
        ).fetchone()
    assert started == {on: True, off: False}
    assert forced == (True,)


def test_every_agent_keeps_its_robot_through_the_seed_backfill(
    install: Install, empty_db: str, tmp_path: Path
) -> None:
    """``m06_agents/0025``: every agent there before gets its own id as its seed, the text the UI
    hashed until then, so no robot changes; ``robot_key`` stays null for ``oaf-agent-robots``.
    Run as the migrate login over rows of two workspaces: the table forces the tenant wall on its
    owner too, so a backfill that left the wall up would change no row and the ``NOT NULL`` after
    it would fail. The wall is forced again afterwards."""
    start = {**_current_heads(), "m06_agents": {"0024_version_content_hash"}}
    _migrate_to(install, empty_db, start, tmp_path / "before")
    ids = [uuid.uuid4() for _ in range(3)]
    tenants = [uuid.uuid4(), uuid.uuid4(), uuid.uuid4()]
    with admin(empty_db) as c:
        for agent_id, tenant in zip(ids, tenants, strict=True):
            c.execute(
                "INSERT INTO m06_agents.agents (id, tenant_id, name, created_by) "
                "VALUES (%s, %s, 'A', %s)",
                (agent_id, tenant, "usr_" + "0" * 32),
            )

    _migrate_to(install, empty_db, _at_robot_seeds(), tmp_path / "seeds")

    with admin(empty_db) as c:
        seeds = dict(
            c.execute("SELECT id, avatar_seed FROM m06_agents.agents WHERE robot_key IS NULL")
        )
    assert seeds == {i: from_uuid(i, "agt") for i in ids}
    assert _robot_schema(empty_db) == ("0025_agent_robot_seed", False, True)


def _at_robot_seeds() -> dict[str, set[str]]:
    """Every module at head but M06, stopped before the unique robot index."""
    return {**_current_heads(), "m06_agents": {"0025_agent_robot_seed"}}


def _robot_schema(database: str) -> tuple[str, bool, bool]:
    """M06's revision, whether the unique robot index is there, and the wall on ``agents``."""
    with admin(database) as c:
        row = c.execute(
            "SELECT (SELECT version_num FROM m06_agents.alembic_version), "
            "to_regclass('m06_agents.agents_robot_key_unique') IS NOT NULL, "
            "relrowsecurity AND relforcerowsecurity FROM pg_class "
            "WHERE oid = 'm06_agents.agents'::regclass"
        ).fetchone()
    assert row is not None
    return row


def _plant_agents(database: str, tenant: uuid.UUID, count: int) -> None:
    """``count`` live agents of one workspace with a seed and no robot key, as the rows there
    before robot seeds are."""
    with admin(database) as c:
        c.execute(
            "INSERT INTO m06_agents.agents (tenant_id, name, created_by) "
            "SELECT %s, 'A', %s FROM generate_series(1, %s)",
            (tenant, "usr_" + "0" * 32, count),
        )


async def _robots(url: str, *, apply: bool = False, fill_keys: bool = False) -> None:
    engine = create_engine(url)
    try:
        await resolve_robots(engine, apply=apply, fill_keys=fill_keys)
    finally:
        await engine.dispose()


def _agent_robots(database: str) -> list[tuple[str, int | None, bool]]:
    """Every planted agent's seed, key and whether it is live, deleted ones first."""
    with admin(database) as c:
        return c.execute(
            "SELECT avatar_seed, robot_key, state <> 'deleted' FROM m06_agents.agents "
            "ORDER BY state <> 'deleted', avatar_seed, robot_key"
        ).fetchall()


def test_the_unique_robot_index_is_refused_while_two_agents_hold_one_key(
    install: Install, empty_db: str, tmp_path: Path
) -> None:
    """``m06_agents/0026``: refused while two live agents of a workspace hold one robot key, naming
    the command and leaving the database at ``0025`` with the wall forced; made once
    ``oaf-agent-robots --apply`` has run. A deleted agent counts for nothing."""
    _migrate_to(install, empty_db, _at_robot_seeds(), tmp_path)
    url = install.url("oaf_owner", empty_db)
    for tenant in (uuid.uuid4(), uuid.uuid4()):
        _plant_agents(empty_db, tenant, 3)
    with admin(empty_db) as c:
        # One robot for all six, three in each workspace; one of each workspace is deleted.
        c.execute(
            "UPDATE m06_agents.agents SET avatar_seed = 'agt_one', robot_key = %s",
            (robot_key("agt_one"),),
        )
        c.execute(
            "UPDATE m06_agents.agents SET state = 'deleted', deleted_at = now() "
            "WHERE id IN (SELECT DISTINCT ON (tenant_id) id FROM m06_agents.agents "
            "ORDER BY tenant_id, id)"
        )

    refused = migrate_cli(url)

    assert refused.returncode != 0
    assert "cannot be made unique yet (shared robots: 2)" in refused.stderr
    assert 'Run "oaf-agent-robots --dry-run"' in refused.stderr
    assert _robot_schema(empty_db) == ("0025_agent_robot_seed", False, True)

    asyncio.run(_robots(url, apply=True))
    applied = migrate_cli(url)

    assert applied.returncode == 0, applied.stderr
    assert _robot_schema(empty_db) == ("0026_agent_robot_key_unique", True, True)


def test_the_unique_robot_index_is_made_over_agents_with_no_key_and_changes_none(
    install: Install, empty_db: str, tmp_path: Path
) -> None:
    """``m06_agents/0026`` over the rows ``0025`` left, two of them drawing one robot: a null key
    refuses nothing and no row is touched. ``--fill-keys`` then keys the robot no two share, and
    ``--apply`` the rest, with the index in place."""
    _migrate_to(install, empty_db, _at_robot_seeds(), tmp_path)
    url = install.url("oaf_owner", empty_db)
    _plant_agents(empty_db, uuid.uuid4(), 3)
    with admin(empty_db) as c:
        c.execute("UPDATE m06_agents.agents SET avatar_seed = 'agt_one'")
        c.execute(
            "UPDATE m06_agents.agents SET avatar_seed = 'agt_two' "
            "WHERE id = (SELECT id FROM m06_agents.agents ORDER BY id LIMIT 1)"
        )
    one, two = robot_key("agt_one"), robot_key("agt_two")
    assert one != two
    before = _agent_robots(empty_db)

    upgraded = migrate_cli(url)

    assert upgraded.returncode == 0, upgraded.stderr
    assert _robot_schema(empty_db) == ("0026_agent_robot_key_unique", True, True)
    assert _agent_robots(empty_db) == before

    asyncio.run(_robots(url, fill_keys=True))
    assert _agent_robots(empty_db) == [
        ("agt_one", None, True),
        ("agt_one", None, True),
        ("agt_two", two, True),
    ]
    asyncio.run(_robots(url, apply=True))
    rows = _agent_robots(empty_db)
    assert all(key == robot_key(seed) for seed, key, _ in rows if key is not None)
    assert len({key for _, key, _ in rows}) == 3 and None not in {key for _, key, _ in rows}
    assert ("agt_one", one, True) in rows and ("agt_two", two, True) in rows


A110 = "m01_identity.write_membership_events(uuid)"


def _m01_head() -> str:
    """M1's chain head, computed from the scripts. The stamp below moves it back past 0010 and
    returns it here, so it has to be the revision the version table actually holds.

    Computed rather than written down: as a constant this read ``0012_refresh_families`` and
    oaf-api#16 added ``0013``, so the ``UPDATE ... WHERE version_num = '0012...'`` matched no row,
    the stamp never moved, and the test saw no findings and asserted that against a list of one.
    **It fails towards "the mechanism is broken" rather than "the constant is stale"**, which is
    the expensive direction: the first suspicion is granted_later, which was fine. Every future
    migration in this chain would have paid it again -- and one immediately did: oaf-api#239 added
    ``0014`` and had to hand-bump this constant to match, which is the conflict this resolution
    replaced. That is the second payment in two days, which is the argument for computing it.
    """
    scripts = module_scripts("m01_identity")
    assert scripts is not None, "m01_identity ships no migrations"
    parents = {parent for _, parents in scripts.revisions.values() for parent in parents}
    heads = sorted(set(scripts.revisions) - parents)
    assert len(heads) == 1, f"m01_identity has {len(heads)} heads: {heads}"
    return heads[0]


M01_HEAD = _m01_head()


def _stamp_m01(superuser: psycopg.Connection, frm: str, to: str) -> None:
    """Move M1's recorded revision, and refuse if the row it was meant to move was not there."""
    moved = superuser.execute(
        "UPDATE m01_identity.alembic_version SET version_num = %s WHERE version_num = %s",
        (to, frm),
    ).rowcount
    assert moved == 1, (
        f"m01_identity.alembic_version does not say {frm!r}: the stamp moved nothing, so every "
        "finding below would be the head's (is M1's chain one head, and is it the one migrated?)"
    )


def _a110_findings(conn: Connection) -> list[str]:
    try:
        return [
            f
            for f in check(conn, MANIFEST, phase=CURRENT_PHASE)
            if f.startswith(f"definer {A110}:")
        ]
    finally:
        conn.rollback()


def test_a_later_grant_is_owed_only_once_its_revision_has_run(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """Both directions of ``granted_later``, on M1 put back to the revision before sign-up.

    Stamping the version table is a simulation, and that is deliberate here: this pins the guard's
    reading of the state, which the upgrade test above cannot isolate. With the version at
    ``0009``, A110's grant to ``oaf_invitation_accept`` is not owed yet -- so holding it is a
    finding and lacking it is not. At head both are the other way round.
    """
    assert _a110_findings(owner_conn) == []
    _stamp_m01(superuser, M01_HEAD, "0009_my_profile")
    # The grant still there: present before the revision that grants it.
    assert _a110_findings(owner_conn) == [
        f"definer {A110}: executable by ['oaf_app', 'oaf_invitation_accept'] (pinned ['oaf_app'])"
    ]
    superuser.execute("SET ROLE m01_identity_membership_events")
    superuser.execute(f"REVOKE EXECUTE ON FUNCTION {A110} FROM oaf_invitation_accept")
    superuser.execute("RESET ROLE")
    assert _a110_findings(owner_conn) == []  # what an upgrade's oaf pass sees
    _stamp_m01(superuser, "0009_my_profile", M01_HEAD)
    assert _a110_findings(owner_conn) == [
        f"definer {A110}: executable by ['oaf_app'] (pinned ['oaf_app', 'oaf_invitation_accept'])"
    ]


CURRENT_TENANT = "oaf.current_tenant()"


def test_m9s_definer_owner_may_ask_for_the_tenant_and_nothing_wider(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    """oaf/0035 (oaf-orchestrator#30): A20 takes its caller's tenant from ``oaf.current_tenant()``,
    as its owner. The grant is owed once that revision has run and is a finding before it."""

    def findings() -> list[str]:
        try:
            found = check(owner_conn, MANIFEST, phase=CURRENT_PHASE)
        finally:
            owner_conn.rollback()
        return [f for f in found if f.startswith(f"definer {CURRENT_TENANT}:")]

    def stamp(revision: str) -> None:
        assert (
            superuser.execute(
                "UPDATE oaf.alembic_version SET version_num = %s", (revision,)
            ).rowcount
            == 1
        )

    acl = superuser.execute(
        "SELECT a.privilege_type, a.is_grantable FROM pg_proc p, aclexplode(p.proacl) a "
        "WHERE p.oid = %s::regprocedure AND a.grantee = %s::regrole",
        (CURRENT_TENANT, M09_DEFINER),
    ).fetchall()
    assert acl == [("EXECUTE", False)]
    assert findings() == []

    head = superuser.execute("SELECT version_num FROM oaf.alembic_version").fetchone()
    assert head is not None
    stamp("0034_narrow_sweep_reads")
    (early,) = findings()
    assert "executable by" in early and M09_DEFINER in early
    superuser.execute(f"REVOKE EXECUTE ON FUNCTION {CURRENT_TENANT} FROM {M09_DEFINER}")
    assert findings() == []
    stamp(head[0])
    (missing,) = findings()
    assert "executable by" in missing and M09_DEFINER in missing
