# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``upgrade-check`` against a real Postgres, with the real dry-run program (oaf-api#135).

Everything here is real except two seams, each named:

* **the backup and its restore.** ``pg_dump`` and ``pg_restore`` are not on the hosts that run this
  suite, and they are ``backup``'s and ``restore``'s own code (oaf-api#134), exercised end to end by
  the install tests of oaf-api#333. So the backup seam writes an empty set and the restore seam
  leaves the scratch database empty -- which makes the dry run migrate it from **base to head**, the
  largest upgrade there is;
* **where the dry-run program runs.** In the install it runs in a container of the target image;
  here it runs as ``python -m oaf_api.m17_setup.commands.dryrun_migrate`` from this checkout, with
  the same environment and the same password file. Same program, same login, same database.

The scratch database is created, granted, migrated, guarded and dropped by the command itself, as
``oaf_maint``, on the same server as the live database -- which is what these tests are about.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2 as httpx
import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo
from sqlalchemy.engine import make_url

from oaf_api.db.guard.manifest import OBJECT_OWNER_ROLES
from oaf_api.m17_setup.commands import dryrun_migrate
from oaf_api.m17_setup.commands.backup import BackupResult
from oaf_api.m17_setup.commands.restore import _reapply_database_state
from oaf_api.m17_setup.commands.upgrade import (
    NEW_BOOTSTRAP_FIRST,
    DryRunReport,
    UpgradeCheckRefused,
    UpgradeCheckResult,
    role_findings,
    upgrade_check,
)
from oaf_api.m17_setup.commands.workflow_checks import WorkflowsChecked
from tests.dbsupport import ADMIN_URL, Install, admin, url_for
from tests.m17.harness import World

MAINT = "oaf_maint"


def _maint_password(install: Install) -> str:
    """Bootstrap prints the maintenance password once, as its last line, and writes it nowhere."""
    install.ensure()
    lines = [ln for ln in install.operator_output.splitlines() if ln.strip()]
    return lines[-1].strip()


@pytest.fixture
def maint_conninfo(install: Install, fresh_db: str) -> str:
    return url_for(MAINT, _maint_password(install), fresh_db)


@pytest.fixture
def no_scratch_left() -> Iterator[None]:
    """Every scratch database this test's cluster holds, dropped after, whatever happened."""
    yield
    with admin() as c:
        for (name,) in c.execute(
            "SELECT datname FROM pg_database WHERE datname LIKE 'oaf\\_dryrun\\_%'"
        ).fetchall():
            c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


def _scratch_databases() -> set[str]:
    with admin() as c:
        rows = c.execute(
            "SELECT datname FROM pg_database WHERE datname LIKE 'oaf\\_dryrun\\_%'"
        ).fetchall()
    return {str(r[0]) for r in rows}


def checksum(database: str, *, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """``{table: md5 of its rows in a fixed order}`` for every table of every non-system schema.

    Read as the cluster administrator, so RLS hides nothing.
    """
    out: dict[str, str] = {}
    with admin(database) as c:
        tables = c.execute(
            "SELECT n.nspname, c.relname FROM pg_class c"
            " JOIN pg_namespace n ON n.oid = c.relnamespace"
            " WHERE c.relkind IN ('r', 'p')"
            " AND n.nspname NOT IN ('pg_catalog', 'information_schema')"
            " AND n.nspname NOT LIKE 'pg\\_%' ORDER BY 1, 2"
        ).fetchall()
        for schema, table in tables:
            name = f"{schema}.{table}"
            if name in skip:
                continue
            row = c.execute(
                sql.SQL(
                    "SELECT count(*),"
                    " md5(coalesce(string_agg(t::text, E'\\n' ORDER BY t::text), ''))"
                    " FROM {}.{} AS t"
                ).format(sql.Identifier(schema), sql.Identifier(table))
            ).fetchone()
            assert row is not None
            out[name] = f"{row[0]}:{row[1]}"
    return out


#: The one table the check writes in the live database, by contract: its own history (M17 section
#: 2b, "written by the commands as oaf_maint"). Excluded from the checksum and asserted separately.
RECORDS = "m17_setup.maintenance_records"


class LocalMigrate:
    """The dry-run program, run from this checkout as the container would run it."""

    def __init__(self, install: Install) -> None:
        self.install = install

    async def __call__(self, scratch: str) -> DryRunReport:
        base = make_url(ADMIN_URL)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("PG", "OAF_"))}
        env.update(
            {
                dryrun_migrate.DATABASE_ENV: scratch,
                dryrun_migrate.HOST_ENV: base.host or "localhost",
                dryrun_migrate.PORT_ENV: str(base.port or 5432),
                dryrun_migrate.PASSWORD_FILE_ENV: str(
                    self.install.secrets_dir / "oaf_owner.password"
                ),
            }
        )
        loop = asyncio.get_running_loop()
        started = loop.time()
        done = await asyncio.to_thread(
            subprocess.run,
            [sys.executable, "-m", "oaf_api.m17_setup.commands.dryrun_migrate"],
            capture_output=True,
            text=True,
            env=env,
            timeout=900,
            check=False,
        )
        return DryRunReport.from_output(
            done.stdout,
            exit_code=done.returncode,
            stderr=done.stderr,
            seconds=loop.time() - started,
        )


async def _empty_backup(out: Path) -> BackupResult:
    out.mkdir()
    now = datetime.now(UTC)
    return BackupResult(
        out=out, record_id=uuid.uuid4(), sealed_key_count=0, started_at=now, finished_at=now
    )


async def _empty_restore(_scratch_conninfo: str, _dump: Path) -> None:
    return None


async def _plenty() -> int:
    return 1 << 50


async def _run(
    maint_conninfo: str, tmp_path: Path, migrate: Any, **overrides: Any
) -> UpgradeCheckResult:
    seams: dict[str, Any] = {
        "free_bytes": _plenty,
        "take_backup": _empty_backup,
        "restore_into": _empty_restore,
        "reapply_state": _reapply_database_state,
        "migrate": migrate,
        "check_workflows": _no_published_workflows,
    }
    seams.update(overrides)
    return await upgrade_check(
        to_version="next-good",
        out=tmp_path / "check",
        conninfo=maint_conninfo,
        from_version="0.2.0",
        **seams,
    )


async def _no_published_workflows(_c: str, _release: dict[str, Any]) -> WorkflowsChecked:
    """The published-definition check (oaf-api#69) over a copy with nothing published.

    A required argument of ``upgrade_check``, so a run that checks no published workflow says so
    here rather than by leaving a keyword out. The real one is
    ``tests/m17/test_workflows_in_checks.py``.
    """
    return WorkflowsChecked(report={"ran": True})


def _records(database: str) -> list[dict[str, Any]]:
    with admin(database) as c:
        rows = c.execute(
            "SELECT kind, from_version, to_version, result, report FROM "
            + RECORDS
            + " WHERE kind = 'upgrade_check' ORDER BY started_at"
        ).fetchall()
    return [{"kind": r[0], "from": r[1], "to": r[2], "result": r[3], "report": r[4]} for r in rows]


async def test_upgrade_check_never_touches_live_database_db(
    install: Install, fresh_db: str, maint_conninfo: str, tmp_path: Path, no_scratch_left: None
) -> None:
    """The live database's rows are byte-for-byte the same after a full check, bar its own record.

    And the pass is real: every shipped module migrated on the scratch copy, the guard and the
    module-edge check ran clean, Alembic's offline SQL was written, and the copy is gone.
    """
    before = checksum(fresh_db, skip=frozenset({RECORDS}))
    assert before, "the instrument saw no tables"
    restored_into: list[str] = []

    async def writes_rows(scratch_conninfo: str, _dump: Path) -> None:
        # A restore writes rows into whatever it is handed; so does this, so a check that handed
        # it the live database would change the live checksum.
        with psycopg.connect(scratch_conninfo, autocommit=True) as c:
            restored_into.append(c.execute("SELECT current_database()").fetchone()[0])  # type: ignore[index]
            c.execute("CREATE TABLE public.oaf_restored (x int)")
            c.execute("INSERT INTO public.oaf_restored VALUES (1)")

    result = await _run(maint_conninfo, tmp_path, LocalMigrate(install), restore_into=writes_rows)

    after = checksum(fresh_db, skip=frozenset({RECORDS}))
    assert after == before
    assert restored_into == [result.scratch_database]
    report = result.report
    assert report["failure"] is None, report["failure"]
    assert report["guard_findings"] == [] and report["module_edge_findings"] == []
    assert report["modules"] and all(m["ok"] for m in report["modules"])
    assert report["scratch_dropped"] is True
    assert result.scratch_database not in _scratch_databases()
    assert (
        "CREATE TABLE m17_setup.maintenance_records"
        in (tmp_path / "check" / "offline.sql").read_text()
    )
    (row,) = _records(fresh_db)
    assert (row["result"], row["from"], row["to"]) == ("ok", "0.2.0", "next-good")
    assert row["report"]["offline_sql"]["sha256"] == report["offline_sql"]["sha256"]

    # The negative control for the instrument: one changed row changes the checksum.
    with admin(fresh_db) as c:
        c.execute("UPDATE m17_setup.setup_state SET token_purpose = token_purpose WHERE id = 1")
        c.execute("CREATE TABLE public.oaf_probe_row (x int)")
        c.execute("INSERT INTO public.oaf_probe_row VALUES (1)")
    assert checksum(fresh_db, skip=frozenset({RECORDS})) != before


async def test_upgrade_check_always_drops_scratch_database_when_migration_fails_midway_db(
    install: Install, fresh_db: str, maint_conninfo: str, tmp_path: Path, no_scratch_left: None
) -> None:
    """A migration that fails after earlier modules committed: refused, reported, and dropped.

    The failure is real, not simulated: the restore seam plants, as the migrate login, the table the
    last module's first revision creates, so every module before it migrates and commits, and that
    one fails.
    """

    async def planted(scratch_conninfo: str, _dump: Path) -> None:
        # As the migrate login, so every earlier module's guard can read it; only the module
        # whose revision creates this table trips over it.
        with psycopg.connect(scratch_conninfo, autocommit=True) as c:
            database = c.execute("SELECT current_database()").fetchone()[0]  # type: ignore[index]
            c.execute(
                sql.SQL("GRANT CREATE ON DATABASE {} TO oaf_owner").format(sql.Identifier(database))
            )
            c.execute("SET ROLE oaf_owner")
            c.execute("CREATE SCHEMA m17_setup")
            c.execute("CREATE TABLE m17_setup.setup_state (planted int)")

    with pytest.raises(UpgradeCheckRefused) as refused:
        await _run(maint_conninfo, tmp_path, LocalMigrate(install), restore_into=planted)
    assert refused.value.code == "upgrade.dry_run_failed"
    report = refused.value.report
    assert report["failure"]["module"] == "m17_setup"
    assert [m["module"] for m in report["modules"] if m["ok"]][:1] == ["oaf"]
    assert report["modules"][-1] == {**report["modules"][-1], "module": "m17_setup", "ok": False}
    assert report["scratch_dropped"] is True
    assert _scratch_databases() == set()
    (row,) = _records(fresh_db)
    assert row["result"] == "failed"
    assert row["report"]["failure"]["module"] == "m17_setup"


async def test_upgrade_check_reports_what_would_break_db(
    install: Install, fresh_db: str, maint_conninfo: str, tmp_path: Path, no_scratch_left: None
) -> None:
    """Migrations that succeed onto a database the guard rejects: the finding is the report.

    The restore seam plants a table no manifest pins, readable by ``oaf_app`` without row-level
    security; the new release's migrations apply, and the guard names the table.
    """

    async def planted(scratch_conninfo: str, _dump: Path) -> None:
        with psycopg.connect(scratch_conninfo, autocommit=True) as c:
            c.execute("CREATE SCHEMA m99_planted")
            c.execute("CREATE TABLE m99_planted.unpinned (x int)")
            # Reachable by an application role with no row-level security: what the guard is for.
            c.execute("GRANT USAGE ON SCHEMA m99_planted TO oaf_app")
            c.execute("GRANT SELECT ON m99_planted.unpinned TO oaf_app")

    with pytest.raises(UpgradeCheckRefused) as refused:
        await _run(maint_conninfo, tmp_path, LocalMigrate(install), restore_into=planted)
    assert refused.value.code == "upgrade.guard_failed"
    report = refused.value.report
    # The guard runs inside the migrate step after each module, so it stops the run there; every
    # statement of that module had applied, which is how this is told from a failed migration.
    assert report["failure"]["step"] == "guard", report["failure"]
    found = report["guard_findings"] + report["module_edge_findings"]
    assert any("m99_planted" in f for f in found), found
    assert _scratch_databases() == set()
    (row,) = _records(fresh_db)
    assert row["result"] == "failed" and row["report"]["guard_findings"]


async def test_upgrade_check_drops_scratch_database_when_interrupted_db(
    install: Install, fresh_db: str, maint_conninfo: str, tmp_path: Path, no_scratch_left: None
) -> None:
    """Cancelled while the scratch copy exists -- what SIGTERM does to the command -- it is dropped
    and the record closes as ``interrupted`` rather than staying open."""
    seen: list[str] = []

    async def cancelled(scratch: str) -> DryRunReport:
        seen.extend(_scratch_databases())
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await _run(maint_conninfo, tmp_path, cancelled)
    assert len(seen) == 1, "the scratch copy did not exist while the migrate step ran"
    assert _scratch_databases() == set()
    (row,) = _records(fresh_db)
    assert row["result"] == "interrupted"


async def test_upgrade_check_refuses_when_disk_short_db(
    install: Install, fresh_db: str, maint_conninfo: str, tmp_path: Path, no_scratch_left: None
) -> None:
    """Short of the live database's real size plus 20 %: no backup, no scratch copy, a record."""
    backed_up: list[Path] = []

    async def backup(out: Path) -> BackupResult:
        backed_up.append(out)
        return await _empty_backup(out)

    with admin(fresh_db) as c:
        size = int(c.execute("SELECT pg_database_size(current_database())").fetchone()[0])  # type: ignore[index]

    async def short() -> int:
        return size  # the size itself, without the margin

    async def never(_scratch: str) -> DryRunReport:
        raise AssertionError("the migrate step ran on a refused check")

    with pytest.raises(UpgradeCheckRefused) as refused:
        await _run(maint_conninfo, tmp_path, never, free_bytes=short, take_backup=backup)
    assert refused.value.code == "upgrade.insufficient_space"
    assert backed_up == [] and _scratch_databases() == set()
    (row,) = _records(fresh_db)
    assert row["result"] == "failed"
    assert row["report"]["space"]["database_bytes"] >= size


#: ``oaf_maint``'s memberships before 0.7.0 (ADR 0010 point 7a's original list).
_BEFORE_070 = frozenset({"oaf_owner", "oaf_fleet", "oaf_minting"})


def _grant_maint(role: str, grantors: list[str], *, take: bool) -> None:
    """Every grant of ``role`` to ``oaf_maint``, taken away or given back as bootstrap makes it."""
    with admin() as c:
        for grantor in grantors:
            template = (
                "REVOKE {} FROM {} GRANTED BY {}"
                if take
                else "GRANT {} TO {} WITH INHERIT TRUE, SET TRUE GRANTED BY {}"
            )
            c.execute(
                sql.SQL(template).format(
                    sql.Identifier(role), sql.Identifier(MAINT), sql.Identifier(grantor)
                )
            )


async def test_upgrade_check_refuses_before_writing_when_the_roles_are_not_this_releases_db(
    install: Install, fresh_db: str, maint_conninfo: str, tmp_path: Path, no_scratch_left: None
) -> None:
    """The roles are the cluster's, so the scratch copy shares them, and they are what the new
    release's bootstrap leaves -- which has not run when the check does. Planted: one owner role
    taken from ``oaf_maint``, the state every install bootstrapped before 0.7.0 is in (it holds
    none of them). The check refuses with the role finding and the remedy, before the backup and
    before any scratch copy; on 0.7.0 the same install failed later and opaquely, at the first
    ``ALTER ... OWNER TO`` of the restore. The control: the membership given back, the same
    check passes, so the refusal was the roles and nothing else."""
    with admin() as c:
        held = c.execute(
            "SELECT g.rolname, pg_get_userbyid(a.grantor) FROM pg_auth_members a"
            " JOIN pg_roles g ON g.oid = a.roleid"
            " WHERE a.member = (SELECT oid FROM pg_roles WHERE rolname = %s)"
            " AND g.rolname = ANY(%s) ORDER BY 1",
            (MAINT, sorted(OBJECT_OWNER_ROLES - _BEFORE_070)),
        ).fetchall()
    assert held, "oaf_maint holds no owner role beyond the original three: nothing to plant"
    role = str(held[0][0])
    grantors = [str(g) for r, g in held if r == role]  # every grant of it, so none is left
    assert role_findings(maint_conninfo) == [], "the roles had findings before the plant"
    backed_up: list[Path] = []

    async def backup(out: Path) -> BackupResult:
        backed_up.append(out)
        return await _empty_backup(out)

    async def never(_scratch: str) -> DryRunReport:
        raise AssertionError("the migrate step ran on a refused check")

    _grant_maint(role, grantors, take=True)
    try:
        with pytest.raises(UpgradeCheckRefused) as refused:
            await _run(maint_conninfo, tmp_path, never, take_backup=backup)
    finally:
        _grant_maint(role, grantors, take=False)
    assert refused.value.code == "upgrade.dry_run_failed"
    assert NEW_BOOTSTRAP_FIRST in refused.value.detail
    findings = refused.value.report["role_findings"]
    short = [f for f in findings if f.startswith(f"role {MAINT}: member of ")]
    assert short and role not in short[0].split("(pinned")[0], findings
    assert backed_up == [] and _scratch_databases() == set()
    (row,) = _records(fresh_db)
    assert row["result"] == "failed"
    assert "backup" not in row["report"]

    assert role_findings(maint_conninfo) == []
    passed = await _run(maint_conninfo, tmp_path / "again", LocalMigrate(install))
    assert passed.report["role_findings"] == []
    assert passed.report["result"] == "ok"


async def test_only_copies_left_by_interrupted_checks_are_swept_db(
    install: Install, fresh_db: str, maint_conninfo: str, tmp_path: Path, no_scratch_left: None
) -> None:
    """An earlier check killed outright (SIGKILL cannot be caught) leaves its copy, and the next
    check drops it. Every copy that is not provably that is left alone: one a running check holds
    the lock on, one somebody is connected to, one no check's record names, one this login does
    not own."""
    names = {k: f"oaf_dryrun_19990101000000_{k * 8}" for k in "abcde"}
    with psycopg.connect(maint_conninfo, autocommit=True) as c:
        for k in "abcd":
            c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(names[k])))
    with admin() as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(names["e"])))
    with admin(fresh_db) as c:
        for k in "abce":  # d is named by no record
            c.execute(
                "INSERT INTO " + RECORDS + " (id, kind, started_at, finished_at, result, report)"
                " VALUES (%s, 'upgrade_check', now() - interval '1 day', now() - interval '1 day',"
                " 'interrupted', jsonb_build_object('scratch_database', %s::text))",
                (uuid.uuid4(), names[k]),
            )
    # b: a running check, holding its lock in the live database as `hold_scratch` does.
    running = psycopg.connect(maint_conninfo, autocommit=True)
    running.execute("SELECT pg_advisory_lock(hashtext(%s))", ("oaf-upgrade-check:" + names["b"],))
    # c: no lock, but a session connected to it.
    connected = psycopg.connect(make_conninfo(maint_conninfo, dbname=names["c"]), autocommit=True)

    async def short() -> int:
        return 0

    async def never(_scratch: str) -> DryRunReport:
        raise AssertionError("unreachable")

    try:
        with pytest.raises(UpgradeCheckRefused):
            await _run(maint_conninfo, tmp_path, never, free_bytes=short)
    finally:
        running.close()
        connected.close()
    assert _scratch_databases() == {names[k] for k in "bcde"}
    row = _records(fresh_db)[-1]
    assert row["report"]["leftovers_dropped"] == [names["a"]]
    assert row["report"]["leftovers_in_use"] == [names["b"], names["c"]]


async def test_a_running_check_holds_its_lock_and_names_its_copy_db(
    install: Install, fresh_db: str, maint_conninfo: str, tmp_path: Path, no_scratch_left: None
) -> None:
    """While the migrate step runs, the copy is named in the check's record and its lock is held,
    so a concurrent check's sweep would leave it alone."""
    seen: dict[str, object] = {}

    async def look(scratch: str) -> DryRunReport:
        with admin(fresh_db) as c:
            seen["named"] = c.execute(
                "SELECT count(*) FROM " + RECORDS + " WHERE finished_at IS NULL"
                " AND report ->> 'scratch_database' = %s",
                (scratch,),
            ).fetchone()[0]  # type: ignore[index]
            seen["free"] = c.execute(
                "SELECT pg_try_advisory_lock(hashtext(%s))", ("oaf-upgrade-check:" + scratch,)
            ).fetchone()[0]  # type: ignore[index]
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await _run(maint_conninfo, tmp_path, look)
    assert seen == {"named": 1, "free": False}


async def test_the_dry_run_program_keeps_the_password_out_of_its_report_db(
    install: Install, fresh_db: str, tmp_path: Path, no_scratch_left: None
) -> None:
    """A login that fails is reported, and the password it tried is not in the report."""
    with admin() as c:
        c.execute("CREATE DATABASE oaf_dryrun_20000101000000")
    # Every character a URL or a pgpass line treats specially, and a unique tail to search for.
    wrong = "w@ng:p/w%2B+" + uuid.uuid4().hex
    pw = tmp_path / "oaf_owner.password"
    pw.write_text(wrong)
    base = make_url(ADMIN_URL)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PG", "OAF_"))}
    env.update(
        {
            dryrun_migrate.DATABASE_ENV: "oaf_dryrun_20000101000000",
            dryrun_migrate.HOST_ENV: base.host or "localhost",
            dryrun_migrate.PORT_ENV: str(base.port or 5432),
            dryrun_migrate.PASSWORD_FILE_ENV: str(pw),
        }
    )
    done = subprocess.run(
        [sys.executable, "-m", "oaf_api.m17_setup.commands.dryrun_migrate"],
        capture_output=True,
        text=True,
        env=env,
        timeout=300,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    line = done.stdout.strip().splitlines()[-1]
    body = json.loads(line[len(dryrun_migrate.REPORT_MARKER) :])
    assert body["failure"] is not None
    for form in dryrun_migrate.secret_forms(wrong) + [wrong.split("+")[-1]]:
        assert form not in done.stdout and form not in done.stderr, form


async def test_the_scratch_copy_is_dropped_past_a_session_the_migrate_step_left_open_db(
    install: Install, fresh_db: str, maint_conninfo: str, tmp_path: Path, no_scratch_left: None
) -> None:
    """A migrate step that leaves a session on the copy -- a container that has not exited yet --
    does not stop the drop: ``oaf_maint`` ends sessions of the roles it is a member of, then drops.

    The drop is not ``WITH (FORCE)``, because FORCE refuses outright when any backend on the
    database is one this login may not signal, such as an autovacuum worker (seen in CI).
    """
    held: list[psycopg.Connection[Any]] = []

    async def leaves_a_session(scratch: str) -> DryRunReport:
        held.append(psycopg.connect(install.url("oaf_owner", scratch), autocommit=True))
        return DryRunReport(modules=[{"module": "oaf", "ok": True}])

    try:
        result = await _run(maint_conninfo, tmp_path, leaves_a_session)
    finally:
        for conn in held:
            conn.close()
    assert result.report["scratch_dropped"] is True
    assert _scratch_databases() == set()
    assert _records(fresh_db)[-1]["result"] == "ok"


async def test_last_upgrade_check_lists_what_would_break(
    install: Install,
    fresh_db: str,
    maint_conninfo: str,
    tmp_path: Path,
    no_scratch_left: None,
    world: World,
) -> None:
    """P2-9d's "done when": a failed ``oaf-admin upgrade-check`` is readable through
    ``getLastUpgradeCheck`` with each problem named.

    The whole chain is real -- the command writes the record, A54 reads it back, and the route
    derives the problems -- which is the point. The report's keys are written in
    ``commands/upgrade.py`` and read in ``m17_setup/service.py``, so a rename on either side would
    otherwise leave a passing route answering "nothing would break" about a check that failed.
    The planted guard failure is the one from
    ``test_upgrade_check_reports_what_would_break_db``.
    """

    async def planted(scratch_conninfo: str, _dump: Path) -> None:
        with psycopg.connect(scratch_conninfo, autocommit=True) as c:
            c.execute("CREATE SCHEMA m99_planted")
            c.execute("CREATE TABLE m99_planted.unpinned (x int)")
            c.execute("GRANT USAGE ON SCHEMA m99_planted TO oaf_app")
            c.execute("GRANT SELECT ON m99_planted.unpinned TO oaf_app")

    with pytest.raises(UpgradeCheckRefused) as refused:
        await _run(maint_conninfo, tmp_path, LocalMigrate(install), restore_into=planted)
    assert refused.value.code == "upgrade.guard_failed"

    # The same wiring ``test_routes.py`` drives, and the installation operator's own session.
    transport = httpx.ASGITransport(app=world.app(world.operator()))
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as http:
        reply = await http.get("/v1/operator/upgrade-check")
    assert reply.status_code == 200, reply.text
    body = reply.json()

    assert body["passed"] is False
    assert body["target_version"] == "next-good"
    # Every finding the command recorded is named by the read, one problem each: the two lists are
    # compared, so a read that answered only the first -- or only the code and not the finding --
    # fails here.
    recorded = refused.value.report
    findings = recorded["guard_findings"] + recorded["module_edge_findings"]
    assert findings, "the planted guard failure recorded no finding to name"
    named = [p["params"]["finding"] for p in body["problems"] if "finding" in p["params"]]
    assert named == findings
    assert any("m99_planted" in finding for finding in named), named
    # And the step the guard stopped at, with the catalogue key the UI renders each problem from.
    assert body["problems"][0]["code"] == "guard_failed"
    assert body["problems"][0]["params"]["module"] == recorded["failure"]["module"]
    assert all(p["message_key"] == f"upgrade_check.{p['code']}" for p in body["problems"])
    # The durations the command measured, read back as it wrote them.
    assert body["durations"] == recorded["durations"]
    assert "migrate_seconds" in body["durations"]


async def test_upgrade_check_runs_the_agent_compatibility_step_on_the_migrated_copy_db(
    install: Install, fresh_db: str, maint_conninfo: str, tmp_path: Path, no_scratch_left: None
) -> None:
    """Phase 3 (oaf-api#55): after a clean migrate, and before the copy is dropped, the step is
    handed the scratch copy and what the real dry-run program said this release provides, and
    its findings are the report's ``compatibility``."""
    seen: list[tuple[str, str, dict[str, Any]]] = []

    async def compatibility(
        scratch_conninfo: str, version: str, release: dict[str, Any]
    ) -> dict[str, Any]:
        with psycopg.connect(scratch_conninfo, autocommit=True) as c:
            database = c.execute("SELECT current_database()").fetchone()[0]  # type: ignore[index]
        seen.append((database, version, release))
        return {"engines_checked": True, "agents": [{"agent_id": "agt_planted"}]}

    result = await _run(
        maint_conninfo, tmp_path, LocalMigrate(install), compatibility=compatibility
    )
    ((database, version, release),) = seen
    assert database == result.scratch_database and version == "next-good"
    assert ["files.read", 1] in release["tools"]
    assert result.report["compatibility"] == {
        "checked": True,
        "engines_checked": True,
        "agents": [{"agent_id": "agt_planted"}],
    }
    assert "1 published agent version finding(s)" in result.report["summary"]
    assert result.scratch_database not in _scratch_databases()
