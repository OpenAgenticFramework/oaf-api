# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin upgrade-check --to <version>``: the pre-upgrade check (contract M17 section 2b).

**Where it runs.** On the host, as the operator, with ``oaf_maint`` -- ruled on oaf-api#134 from
ADR 0010 point 7a, which names ``upgrade-check`` among the seven commands that take that credential
"at run time (prompt or an environment variable of that one command)", "outside every service's
reach". This ticket inherits that ruling rather than re-deriving it.

**What it does, in order** (ADR 0010 point 8):

1. drops any ``oaf_dryrun_*`` database an earlier, interrupted check left behind;
1a. reads the guard's **role** findings for the cluster and **refuses before writing anything** if
   there are any (``upgrade.dry_run_failed``, the findings in the report as ``role_findings``).
   Roles are the cluster's, not the database's, so the scratch copy shares them with the live
   install -- and they are what the **new release's bootstrap** leaves, which runs on its first
   start, before its migrate step, and so has not run yet when this check does. A release that
   widens the roster finishes the older state there: from 0.7.0 bootstrap makes ``oaf_maint`` a
   member of every owner role (ADR 0010 point 7a), and on an install bootstrapped earlier the
   restore below stops at the first object handed to such a role (``must be able to SET ROLE``)
   and the guard after the migrate step fails on the membership. So the operator runs the new
   release's bootstrap first -- it finishes only the states it recognises and drops nothing --
   and the refusal says so. This check does not run it: the live install is read, never changed;
2. measures the live database's size and the free space on the database volume, and **refuses
   before writing anything** if free space is short of the size plus ``SPACE_MARGIN``. A probe that
   cannot answer is a refusal too: "could not measure" must never read as "enough";
3. takes the automatic pre-upgrade backup with ``backup()`` -- the same set a rollback restores, so
   the dry run also proves that backup restores;
4. creates ``oaf_dryrun_<timestamp>``, restores the backup's dump into it and reapplies the
   database-level state a dump does not carry (``restore``'s own function, so the two cannot
   drift), so the guard sees what production would;
5. runs the **new release's** migrate step against it for real, then the guard and
   ``check_module_edges`` -- in a throwaway container of the target image, because the new
   release's migrations exist only there (``dryrun_migrate.py`` is the half that runs inside it);
5a. asks each module whether what it has **published** would still run on the target, against the
   catalogues the target image reported for itself (``DryRunReport.release``). In phase 4
   that is M08: every published workflow version's node kinds, built-in tool pins, expression
   language version and box image version, and every published workflow's tests
   (``commands/workflow_checks.py``). These are **listed, never a refusal**: which published
   workflows would stop working, weighed against what the release brings, is the operator's
   decision, and the migration is what this command's verdict is about. The list is in the report
   and on stdout;
6. records the durations, every failure and finding, and a reference to Alembic's offline SQL in
   ``maintenance_records`` (``kind='upgrade_check'``);
7. **always drops the scratch database** -- on success, on failure, and on interruption. The drop
   is a blocking call in ``finally``, deliberately not an ``await``: a second cancellation cannot
   interrupt it half-way.

**The live database is read, never changed**, with one exception the contract makes: this
command's own ``maintenance_records`` rows (and the backup's) are written there, because that is
where the contract puts the history the operator reads. Nothing else is written to it.

**What the report is for.** ``upgrade`` (oaf-api#136) is to refuse without a passing check for the
target version (M17 open question 7); this row is what it will read. The layout of ``--out``:

```
<out>/
  backup/          # the pre-upgrade backup, exactly as `oaf-admin backup` writes it
  offline.sql      # Alembic's offline SQL for the new release, from the scratch copy's revisions
  report.json      # the same object recorded in maintenance_records.report
```
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
import re
import subprocess
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
from pathlib import Path
from typing import Any

import psycopg
from oaf_kernel.db import maintenance_transaction
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from sqlalchemy import create_engine as sa_create_engine
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.sql.elements import TextClause

from oaf_api.db.guard.check import check_roles
from oaf_api.db.guard.manifest import CURRENT_PHASE, MANIFEST
from oaf_api.db.login import login_engine
from oaf_api.m17_setup.commands.backup import DUMP_NAME, BackupResult
from oaf_api.m17_setup.commands.dryrun_migrate import DRYRUN_PREFIX, REPORT_MARKER
from oaf_api.m17_setup.commands.login_refused import LoginRefused, password_refused
from oaf_api.m17_setup.commands.workflow_checks import WorkflowsChecked, summarise

__all__ = [
    "SPACE_MARGIN",
    "DockerMigrate",
    "DryRunReport",
    "FreeSpaceUnknown",
    "UpgradeCheckError",
    "UpgradeCheckRefused",
    "UpgradeCheckResult",
    "docker_df_free_bytes",
    "host_free_bytes",
    "scratch_name",
    "upgrade_check",
]

#: Free space must be at least the database's size times this. ADR 0010 point 8 asks for "the
#: database's size plus a margin"; oaf-api#135 sets the margin at 20 %.
SPACE_MARGIN = 1.2

OFFLINE_SQL_NAME = "offline.sql"
REPORT_NAME = "report.json"
BACKUP_SUBDIR = "backup"

#: What ``--to`` may be. It becomes an image tag and part of a container name, so nothing outside
#: a tag's own alphabet is accepted -- and it is an argv element, never a shell word.
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
DEFAULT_IMAGE = "ghcr.io/openagenticframework/oaf-api"

_OPEN_RECORD = text(
    "INSERT INTO m17_setup.maintenance_records"
    " (id, kind, from_version, to_version, started_at, report)"
    " VALUES (:id, 'upgrade_check', :from_version, :to_version, :started_at,"
    " CAST(:report AS jsonb))"
)
_CLOSE_RECORD = text(
    "UPDATE m17_setup.maintenance_records"
    " SET finished_at = :finished_at, result = :result, report = CAST(:report AS jsonb)"
    " WHERE id = :id"
)


class UpgradeCheckError(Exception):
    """The check could not be completed. Carries no connection string and no password."""


class UpgradeCheckRefused(Exception):
    """The check ran to a verdict that is a refusal. ``code`` is the contract's message key."""

    def __init__(self, code: str, detail: str, report: dict[str, Any] | None = None) -> None:
        self.code = code
        self.detail = detail
        self.report = report or {}
        super().__init__(code)


class FreeSpaceUnknown(Exception):
    """The free-space probe could not answer. Always a refusal, never "enough"."""


@dataclass(frozen=True)
class DryRunReport:
    """What the new release's migrate step reported about the scratch database."""

    modules: list[dict[str, Any]] = field(default_factory=list)
    failure: dict[str, Any] | None = None
    guard_findings: list[str] = field(default_factory=list)
    module_edge_findings: list[str] = field(default_factory=list)
    offline_sql: str = ""
    offline_sql_unavailable: list[dict[str, Any]] = field(default_factory=list)
    seconds: float = 0.0
    #: What the target release provides, as its ``dryrun_migrate`` reported it
    #: (``compatibility.describe_release``): built-in tools, engines (``None`` when its process
    #: names no engine descriptor), node kinds, expression language and box image versions.
    #: ``None`` when the target did not say -- an image older than this field -- and then nothing
    #: is checked against it rather than every published definition reported as broken.
    release: dict[str, Any] | None = None

    @classmethod
    def from_output(
        cls, stdout: str, *, exit_code: int, stderr: str, seconds: float
    ) -> DryRunReport:
        """Parse the program's one report line. **Anything short of a whole report is a failure.**

        A pass needs all of: exit status 0, exactly the fields the program writes with the types
        it writes them, at least one module and every module applied, the guard and the
        module-edge check stated to have run, and no failure. A field that is missing, of the
        wrong type, or a container that exited non-zero is a failure -- an empty object or a
        truncated line is not a clean dry run, it is no dry run.
        """

        def failed(why: str) -> DryRunReport:
            return cls(
                failure={
                    "step": "report",
                    "exit": exit_code,
                    "detail": why + "; " + stderr[-2000:],
                },
                seconds=seconds,
            )

        lines = [ln for ln in stdout.splitlines() if ln.startswith(REPORT_MARKER)]
        if exit_code != 0:
            return failed(f"the new release's migrate step exited {exit_code}")
        if len(lines) != 1:
            return failed(f"the migrate step wrote {len(lines)} report lines, not one")
        try:
            body = json.loads(lines[0][len(REPORT_MARKER) :])
        except ValueError:
            return failed("unreadable report line")
        if not isinstance(body, dict):
            return failed("the report is not an object")
        named = body.get("failure")
        if isinstance(named, dict) and named:
            # The program named its own failure: a failure whatever else the report holds.
            def strs(key: str) -> list[str]:
                value = body.get(key)
                return [str(f) for f in value] if isinstance(value, list) else []

            modules = body.get("modules")
            return cls(
                modules=list(modules) if isinstance(modules, list) else [],
                failure=named,
                guard_findings=strs("guard_findings"),
                module_edge_findings=strs("module_edge_findings"),
                offline_sql=str(body.get("offline_sql") or ""),
                seconds=seconds,
                release=_release_of(body),
            )
        problems = _report_problems(body)
        if problems:
            return failed("incomplete report: " + ", ".join(problems))
        return cls(
            modules=list(body["modules"]),
            failure=body["failure"],
            guard_findings=[str(f) for f in body["guard_findings"]],
            module_edge_findings=[str(f) for f in body["module_edge_findings"]],
            offline_sql=str(body.get("offline_sql") or ""),
            offline_sql_unavailable=list(body.get("offline_sql_unavailable") or []),
            seconds=seconds,
            release=_release_of(body),
        )


def _release_of(body: dict[str, Any]) -> dict[str, Any] | None:
    """``release`` from a dry-run report, or ``None`` when the target did not say.

    Not among ``_report_problems``'s required fields: a target image older than this release
    writes no such key, and a document the host can do without must not turn a clean dry run into
    "no dry run". Anything that is not an object is read the same way as its absence.
    """
    release = body.get("release")
    return release if isinstance(release, dict) and release else None


def _report_problems(body: dict[str, Any]) -> list[str]:
    """What is missing or wrong in a report, by name. Empty only for a whole report."""
    problems: list[str] = []
    modules = body.get("modules")
    if not isinstance(modules, list) or not modules:
        problems.append("no modules")
    elif not all(
        isinstance(m, dict) and isinstance(m.get("module"), str) and isinstance(m.get("ok"), bool)
        for m in modules
    ):
        problems.append("a module entry without a name and a result")
    if "failure" not in body or not (body["failure"] is None or isinstance(body["failure"], dict)):
        problems.append("no failure field")
    for name in ("guard_findings", "module_edge_findings"):
        if not isinstance(body.get(name), list):
            problems.append(f"no {name}")
    if body.get("guard_ran") is not True:
        problems.append("the guard is not stated to have run")
    if not problems and isinstance(modules, list) and not all(m["ok"] for m in modules):
        problems.append("a module did not apply and no failure is named")
    return problems


@dataclass(frozen=True)
class UpgradeCheckResult:
    record_id: uuid.UUID
    scratch_database: str
    report: dict[str, Any]


#: The seams, so the command can be driven without an install. Each default is named in the CLI.
FreeBytes = Callable[[], Awaitable[int]]
TakeBackup = Callable[[Path], Awaitable[BackupResult]]
RestoreInto = Callable[[str, Path], Awaitable[None]]
Migrate = Callable[[str], Awaitable[DryRunReport]]
#: The compatibility step (``compatibility.agent_compatibility``): the scratch copy's conninfo, the
#: target version and what the release provides; the findings as the report records them.
CheckCompatibility = Callable[[str, str, dict[str, Any]], Awaitable[dict[str, Any]]]
ReapplyState = Callable[[str], None]
#: ``(the scratch copy's conninfo, the target release's catalogues)``: what the modules say about
#: their published definitions on that copy. Required, so no caller silently checks nothing.
CheckWorkflows = Callable[[str, dict[str, Any]], Awaitable[WorkflowsChecked]]


def scratch_name(now: datetime, run: str | None = None) -> str:
    """``oaf_dryrun_<timestamp>_<run>``: ADR 0010 point 8's name, plus this run's own suffix.

    The suffix makes the name one run's alone, so two checks started in the same second cannot
    share a database, and the sweep can tell a copy it may drop -- named in a check's record,
    with no check holding its lock -- from one another run is using.
    """
    suffix = run if run is not None else uuid.uuid4().hex[:8]
    return f"{DRYRUN_PREFIX}{now.astimezone(UTC):%Y%m%d%H%M%S}_{suffix}"


#: A name this command could have created, and nothing else.
SCRATCH_NAME = re.compile(rf"{DRYRUN_PREFIX}\d{{14}}_[0-9a-f]{{8}}")
#: The advisory lock a running check holds on its own scratch name, in the live database, for as
#: long as the copy exists. A session lock: a check killed outright loses it with its connection,
#: which is exactly when its copy becomes a leftover.
_LOCK_NAMESPACE = "oaf-upgrade-check:"


def checked_version(to_version: str) -> str:
    if not _VERSION.fullmatch(to_version):
        raise UpgradeCheckError(f"--to {to_version!r} is not a release version")
    return to_version


def _from_version() -> str | None:
    """The release of the ``oaf-admin`` running this check. ``None`` when it cannot say."""
    try:
        return package_version("oaf-api")
    except PackageNotFoundError:
        return None


# --- free space -------------------------------------------------------------------------------


def host_free_bytes(path: Path) -> FreeBytes:
    """Free bytes on the filesystem holding ``path``, for a database volume the host can see."""

    async def probe() -> int:
        try:
            st = os.statvfs(path)
        except OSError as exc:
            raise FreeSpaceUnknown(f"{path}: {exc.strerror}") from None
        return int(st.f_bavail) * int(st.f_frsize)

    return probe


def parse_df(output: str) -> int:
    """Available bytes from POSIX ``df -P -k`` output: the fourth field of its one data row."""
    rows = [ln.split() for ln in output.splitlines() if ln.strip()]
    if len(rows) != 2 or len(rows[1]) < 6 or not rows[1][3].isdigit():
        raise FreeSpaceUnknown(f"unreadable df output: {output[:200]!r}")
    return int(rows[1][3]) * 1024


def docker_df_free_bytes(container: str, data_dir: str) -> FreeBytes:
    """Free bytes on the database volume, measured **inside** the Postgres container.

    The install's database volume is a docker named volume, whose host directory is under
    ``/var/lib/docker`` and not searchable by an ordinary user -- so the question is asked where
    the volume is mounted. ``df`` is in the Postgres image; nothing is installed.
    """

    async def probe() -> int:
        process = await asyncio.create_subprocess_exec(
            "docker",
            "exec",
            container,
            "df",
            "-P",
            "-k",
            data_dir,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await process.communicate()
        if process.returncode != 0:
            raise FreeSpaceUnknown(
                f"df in {container} exited {process.returncode}: {err.decode()[:200]}"
            )
        return parse_df(out.decode())

    return probe


# --- the new release's migrate step, in its own image --------------------------------------------


@dataclass(frozen=True)
class DockerMigrate:
    """Runs ``dryrun_migrate`` in a throwaway container of the target image.

    **No credential crosses into the container by argument or environment.** The migrate login's
    password file is mounted from the install's secrets volume, by subpath and read-only -- the
    file the install's own migrate step reads, and only that one. Everything passed by ``--env`` is
    a name, a host or a port.
    """

    image: str
    network: str
    secrets_volume: str
    db_host: str = "postgres"
    db_port: int = 5432
    timeout: float = 3600.0
    #: Removes the container by name; answers ``None`` when it is gone, or what is left and how to
    #: remove it. ``remove_container`` unless a test replaces it.
    remover: Callable[[str], str | None] | None = None

    def argv(self, scratch: str, name: str) -> list[str]:
        if not scratch.startswith(DRYRUN_PREFIX):
            raise UpgradeCheckError(f"refusing to migrate {scratch!r}: not a scratch database")
        return [
            "docker",
            "run",
            "--rm",
            "--name",
            name,
            "--network",
            self.network,
            "--mount",
            (
                f"type=volume,src={self.secrets_volume},"
                "dst=/run/oaf/secrets/oaf_owner.password,"
                "volume-subpath=oaf_owner.password,readonly"
            ),
            "--env",
            f"OAF_DRYRUN_DATABASE={scratch}",
            "--env",
            f"OAF_DATABASE_HOST={self.db_host}",
            "--env",
            f"OAF_DATABASE_PORT={self.db_port}",
            self.image,
            "python",
            "-m",
            "oaf_api.m17_setup.commands.dryrun_migrate",
        ]

    async def __call__(self, scratch: str) -> DryRunReport:
        name = f"oaf-upgrade-check-{uuid.uuid4().hex[:8]}"
        started = asyncio.get_running_loop().time()
        process = await asyncio.create_subprocess_exec(
            *self.argv(scratch, name),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(process.communicate(), timeout=self.timeout)
        except BaseException as exc:
            # Interrupted or timed out: the client going away does not stop the container, so it
            # is removed by name. The caller's drop_scratch ends any session it still holds on
            # the scratch database either way.
            if process.returncode is None:
                process.kill()
            left = (self.remover or remove_container)(name)
            if isinstance(exc, TimeoutError):
                stopped = UpgradeCheckError(
                    f"the new release's migrate step ran past {self.timeout:g}s and was stopped"
                )
                if left:
                    stopped.add_note(left)
                raise stopped from None
            # The original exception goes on; a container that would not go away rides on it
            # as a note, never in its place.
            if left:
                exc.add_note(left)
            raise
        seconds = round(asyncio.get_running_loop().time() - started, 3)
        return DryRunReport.from_output(
            out.decode(errors="replace"),
            exit_code=process.returncode or 0,
            stderr=err.decode(errors="replace"),
            seconds=seconds,
        )


def remove_container(name: str, run: Runner | None = None) -> str | None:
    """``docker rm -f name``, then **look**: ``None`` only when no such container is listed.

    ``rm`` exiting non-zero is not by itself a failure -- ``--rm`` may have removed it first --
    and exiting zero is not proof either. So the answer comes from listing it afterwards, and a
    listing that cannot be read counts as still there: "could not look" is not "gone".
    """
    run = run or _run_docker
    hint = f"container {name} may still be running; remove it with `docker rm -f {name}`"
    try:
        run(["docker", "rm", "-f", name])
        listed = run(["docker", "ps", "-a", "-q", "--filter", f"name=^/{name}$"])
    except (OSError, subprocess.SubprocessError):
        return hint
    if listed.returncode != 0 or listed.stdout.strip():
        return hint
    return None


# --- database operations as oaf_maint -----------------------------------------------------------


def _admin(conninfo: str, database: str | None = None) -> psycopg.Connection[Any]:
    target = conninfo if database is None else make_conninfo(conninfo, dbname=database)
    return psycopg.connect(target, autocommit=True)


def _guarded(what: str, action: Callable[[], Any]) -> Any:
    """Run ``action``; a driver error leaves as ``UpgradeCheckError`` with its SQLSTATE only.

    psycopg quotes its whole input connection string in some errors, so nothing it raises is let
    out with its message -- the same rule ``backup`` and ``restore`` follow.
    """
    failure: str | None = None
    try:
        return action()
    except psycopg.Error as exc:
        failure = getattr(exc, "sqlstate", None) or type(exc).__name__
    if failure is not None:
        raise UpgradeCheckError(f"{what} failed ({failure})")
    return None  # pragma: no cover


#: What the refusal tells the operator to do about role findings.
NEW_BOOTSTRAP_FIRST = (
    "run the new release's bootstrap first (with its compose file: `docker compose run --rm "
    "bootstrap`), which finishes what an earlier release's bootstrap left and drops nothing, then "
    "run this check again"
)


def role_findings(conninfo: str) -> list[str]:
    """The guard's role findings for the cluster ``conninfo`` reaches, against this release's
    manifest: what this release's bootstrap leaves. Empty when the roles are already this
    release's. Read only; the driver's message is never let out (it can quote the conninfo).
    """
    sqlstate: str | None = None
    engine = sa_create_engine("postgresql+psycopg://", connect_args=conninfo_to_dict(conninfo))
    try:
        with engine.connect() as conn:
            return check_roles(conn, MANIFEST, phase=CURRENT_PHASE)
    except DBAPIError as exc:
        sqlstate = getattr(exc.orig, "sqlstate", None) or "unknown"
    finally:
        engine.dispose()
    raise UpgradeCheckError(f"the cluster's roles could not be read (SQLSTATE {sqlstate})")


def hold_scratch(conninfo: str, name: str) -> psycopg.Connection[Any]:
    """A connection to the live database holding this run's lock on ``name``; close to release.

    Held from before the copy exists until after it is dropped, so no other check's sweep can
    take it for a leftover while this one is using it.
    """

    def run() -> psycopg.Connection[Any]:
        conn = _admin(conninfo)
        try:
            conn.execute("SELECT pg_advisory_lock(hashtext(%s))", (_LOCK_NAMESPACE + name,))
        except BaseException:
            conn.close()
            raise
        return conn

    held: psycopg.Connection[Any] = _guarded("locking the scratch database name", run)
    return held


def _sweep_leftovers(conninfo: str) -> dict[str, list[str]]:
    """Drop the scratch copies **interrupted checks** left behind; leave every other one alone.

    A copy is dropped only when all of these hold, and each is checked here rather than assumed:

    * this login owns it -- ``oaf_maint`` creates them (ADR 0010 point 7a);
    * its name is one this command generates (``SCRATCH_NAME``) **and** an ``upgrade_check``
      record names it -- so it was made by a check, not by hand or by something else;
    * this session can take the advisory lock its check held -- so no running check holds it;
    * nothing is connected to it.

    A copy failing the last two is in use by another run and is reported, not touched. The
    migrate step's own sweep in ``oaf-migrate`` never sees these: it drops only databases whose
    owner the migrate login is a member of, and ``oaf_owner`` is not a member of ``oaf_maint``.
    """

    def run() -> dict[str, list[str]]:
        dropped: list[str] = []
        in_use: list[str] = []
        with _admin(conninfo) as conn:
            names = [
                str(r[0])
                for r in conn.execute(
                    "SELECT d.datname FROM pg_database d"
                    " WHERE d.datname LIKE %s"
                    " AND d.datdba = (SELECT oid FROM pg_roles WHERE rolname = current_user)"
                    " AND d.datname <> current_database()"
                    " AND EXISTS (SELECT 1 FROM m17_setup.maintenance_records r"
                    "   WHERE r.kind = 'upgrade_check'"
                    "   AND r.report ->> 'scratch_database' = d.datname)"
                    " ORDER BY d.datname",
                    (DRYRUN_PREFIX.replace("_", r"\_") + "%",),
                ).fetchall()
            ]
            for name in names:
                if not SCRATCH_NAME.fullmatch(name):
                    continue
                key = _LOCK_NAMESPACE + name
                row = conn.execute("SELECT pg_try_advisory_lock(hashtext(%s))", (key,)).fetchone()
                if not (row and row[0]):
                    in_use.append(name)
                    continue
                try:
                    busy = conn.execute(
                        "SELECT count(*) FROM pg_stat_activity WHERE datname = %s", (name,)
                    ).fetchone()
                    if busy and busy[0]:
                        in_use.append(name)
                        continue
                    try:
                        # Not WITH (FORCE): a session that connected since the count above
                        # makes this fail, and a copy somebody is using is left in place.
                        conn.execute(
                            sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(name))
                        )
                    except psycopg.Error:
                        in_use.append(name)
                        continue
                    dropped.append(name)
                finally:
                    conn.execute("SELECT pg_advisory_unlock(hashtext(%s))", (key,))
        return {"dropped": dropped, "in_use": in_use}

    result: dict[str, list[str]] = _guarded("dropping leftover scratch databases", run)
    return result


def _database_size(conninfo: str) -> tuple[str, int]:
    def run() -> tuple[str, int]:
        with _admin(conninfo) as conn:
            row = conn.execute(
                "SELECT current_database(), pg_database_size(current_database())"
            ).fetchone()
            assert row is not None
            return str(row[0]), int(row[1])

    result: tuple[str, int] = _guarded("measuring the database", run)
    return result


def _create_scratch(conninfo: str, name: str) -> None:
    def run() -> None:
        with _admin(conninfo) as conn:
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))

    _guarded(f"creating {name}", run)


#: How long a scratch drop keeps trying while the database is still in use.
DROP_ATTEMPTS = 20
DROP_PAUSE_SECONDS = 0.5


def drop_scratch(conninfo: str, name: str) -> None:
    """Drop ``name``: end the sessions this login may end, then a plain ``DROP``, retried.

    **Not ``WITH (FORCE)``.** FORCE refuses outright when any backend on the database is one this
    login may not signal -- and an autovacuum worker on a freshly restored copy is exactly that
    (measured in CI: "permission denied to terminate process"). A plain ``DROP`` cancels
    autovacuum workers itself. So the client sessions ``oaf_maint`` may terminate -- the migrate
    step's, which run as ``oaf_owner``, a role it is a member of -- are ended first, and the drop
    is retried while the server still reports the database in use (55006), for a bounded time.
    """
    if not name.startswith(DRYRUN_PREFIX):
        raise UpgradeCheckError(f"refusing to drop {name!r}: not a scratch database")

    def run() -> None:
        with _admin(conninfo) as conn:
            for attempt in range(DROP_ATTEMPTS):
                conn.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                    " WHERE datname = %s AND pid <> pg_backend_pid()"
                    " AND backend_type = 'client backend'"
                    " AND pg_has_role(current_user, usesysid, 'MEMBER')",
                    (name,),
                )
                try:
                    conn.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(name)))
                    return
                except psycopg.errors.ObjectInUse:
                    if attempt == DROP_ATTEMPTS - 1:
                        raise
                    time.sleep(DROP_PAUSE_SECONDS)

    _guarded(f"dropping {name}", run)


def scratch_exists(conninfo: str, name: str) -> bool:
    def run() -> bool:
        with _admin(conninfo) as conn:
            row = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone()
            return row is not None

    result: bool = _guarded("looking up the scratch database", run)
    return result


async def _record(engine: AsyncEngine, statement: TextClause, params: dict[str, object]) -> None:
    """One ``maintenance_records`` write; the driver's exception is not let out (see backup)."""
    sqlstate: str | None = None
    refused: str | None = None
    try:
        async with maintenance_transaction(engine) as conn:
            await conn.execute(statement, params)
    except DBAPIError as exc:
        sqlstate = getattr(exc.orig, "sqlstate", None) or "unknown"
        refused = password_refused(exc)
    if refused is not None:
        raise LoginRefused(refused)
    if sqlstate is not None:
        raise UpgradeCheckError(f"a maintenance record could not be written (SQLSTATE {sqlstate})")


# --- the command --------------------------------------------------------------------------------


def _verdict(dry: DryRunReport) -> tuple[str | None, str]:
    """The refusal code a dry run earns, or ``None`` when it passed; and a one-line summary."""
    if dry.failure is not None and dry.failure.get("step") == "guard":
        return (
            "upgrade.guard_failed",
            f"the guard failed after migrating {dry.failure.get('module')}",
        )
    if dry.failure is not None:
        where = dry.failure.get("module") or dry.failure.get("step")
        return "upgrade.dry_run_failed", f"the migrate step failed at {where}"
    if dry.guard_findings or dry.module_edge_findings:
        return (
            "upgrade.guard_failed",
            f"{len(dry.guard_findings)} guard finding(s) and "
            f"{len(dry.module_edge_findings)} module-edge finding(s) after migrating",
        )
    return None, "the new release migrates the restored backup cleanly"


async def _published_definitions(
    check: CheckWorkflows, conninfo: str, dry: DryRunReport
) -> tuple[dict[str, Any], WorkflowsChecked | None]:
    """Step 5a: what the modules say about their published definitions on the migrated copy.

    Answers a report fragment that **always states whether the check ran**, and the answer itself
    when it did. Never raises: this step lists, so a step that could not run is a line in the
    report and not the reason a clean migration is reported as a failure. What it must not do is
    stay silent, which would read as "nothing is wrong with your published workflows".
    """
    if dry.failure is not None:
        return {"ran": False, "skipped": "the dry run's migrate step did not finish"}, None
    if dry.release is None:
        return {"ran": False, "skipped": "the target release does not report its catalogues"}, None
    try:
        checked = await check(conninfo, dry.release)
    except Exception as exc:  # noqa: BLE001 - the type only; a driver quotes its conninfo
        return {"ran": False, "error": type(exc).__name__}, None
    if checked.report.get("ran") is not True:
        # It answered, and what it answered is that it could not look -- a copy whose workflows
        # would not read comes back with every counter at nought. Summarising **that** would put
        # "0 problems, 0 failed" in the record of a check that saw nothing, which is the one
        # reading this whole step exists to prevent. The fragment keeps its own reason.
        return checked.report, None
    return checked.report, checked


async def upgrade_check(
    *,
    to_version: str,
    out: Path,
    conninfo: str,
    free_bytes: FreeBytes,
    take_backup: TakeBackup,
    restore_into: RestoreInto,
    reapply_state: ReapplyState,
    migrate: Migrate,
    check_workflows: CheckWorkflows,
    from_version: str | None = None,
    image: dict[str, str] | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    compatibility: CheckCompatibility | None = None,
) -> UpgradeCheckResult:
    """Run the pre-upgrade check. Returns on a pass; raises ``UpgradeCheckRefused`` otherwise."""
    to_version = checked_version(to_version)
    if from_version is None:
        from_version = _from_version()
    # A directory this run creates, for the reason `backup` gives: a reused one can mix two runs.
    try:
        out.mkdir(parents=True)
    except FileExistsError:
        raise UpgradeCheckError(
            f"{out} already exists. The check writes its backup and report into a directory it "
            f"creates; name one that does not exist yet."
        ) from None

    record_id = uuid.uuid4()
    started_at = clock()
    report: dict[str, Any] = {"to_version": to_version, "from_version": from_version}
    durations: dict[str, float] = {}
    report["durations"] = durations
    engine = login_engine(conninfo)
    result = "failed"
    scratch = scratch_name(started_at)
    refusal: UpgradeCheckRefused | None = None
    report["scratch_database"] = scratch
    if image is not None:
        report["image"] = image
    # Held before the record names the copy, so no sweep ever sees it named and unlocked.
    lock = hold_scratch(conninfo, scratch)
    try:
        await _record(
            engine,
            _OPEN_RECORD,
            {
                "id": record_id,
                "from_version": from_version,
                "to_version": to_version,
                "started_at": started_at,
                "report": json.dumps({"scratch_database": scratch, "image": image}),
            },
        )
        try:
            # 1. Leftovers first, so the space they hold counts as free.
            swept = _sweep_leftovers(conninfo)
            report["leftovers_dropped"] = swept["dropped"]
            report["leftovers_in_use"] = swept["in_use"]

            # 1a. The roles, which the scratch copy shares with the live install: the new
            # release's bootstrap has to have run (see the module docstring).
            roles = await asyncio.to_thread(role_findings, conninfo)
            report["role_findings"] = roles
            if roles:
                report["summary"] = "the cluster's roles are not this release's"
                raise UpgradeCheckRefused(
                    "upgrade.dry_run_failed",
                    f"the cluster's roles are not this release's ({len(roles)} finding(s): "
                    f"{'; '.join(roles)[:600]}); {NEW_BOOTSTRAP_FIRST}",
                    report,
                )

            # 2. Space, before anything is written.
            live, size = _database_size(conninfo)
            required = math.ceil(size * SPACE_MARGIN)
            try:
                free = await free_bytes()
            except FreeSpaceUnknown as unknown:
                report["space"] = {"database_bytes": size, "required_bytes": required}
                raise UpgradeCheckRefused(
                    "upgrade.insufficient_space",
                    f"free space on the database volume could not be measured ({unknown}); "
                    f"the check does not proceed on a guess",
                    report,
                ) from None
            report["space"] = {
                "database_bytes": size,
                "free_bytes": free,
                "required_bytes": required,
            }
            if free < required:
                raise UpgradeCheckRefused(
                    "upgrade.insufficient_space",
                    f"{free} bytes free; the check needs {required} "
                    f"(the database's {size} bytes plus {round((SPACE_MARGIN - 1) * 100)} %)",
                    report,
                )

            # 3. The pre-upgrade backup: the set a rollback would restore.
            t0 = asyncio.get_running_loop().time()
            taken = await take_backup(out / BACKUP_SUBDIR)
            durations["backup_seconds"] = round(asyncio.get_running_loop().time() - t0, 3)
            report["backup"] = {"record_id": str(taken.record_id), "out": str(taken.out)}

            # 4-5. The scratch database, restored and migrated. Dropped in `finally`, always.
            if live.startswith(DRYRUN_PREFIX):
                # The scratch database is dropped at the end; the live one must never be it.
                raise UpgradeCheckError(
                    f"the maintenance login is attached to {live!r}, a scratch name"
                )
            try:
                # Inside the try whose `finally` drops it: a create that fails part-way, or is
                # interrupted after the server made the database, still leaves nothing behind.
                # The drop is IF EXISTS, and the name is this run's alone (suffix and lock).
                _create_scratch(conninfo, scratch)
                scratch_conninfo = make_conninfo(conninfo, dbname=scratch)
                t0 = asyncio.get_running_loop().time()
                await restore_into(scratch_conninfo, taken.out / DUMP_NAME)
                await asyncio.to_thread(reapply_state, scratch_conninfo)
                durations["restore_seconds"] = round(asyncio.get_running_loop().time() - t0, 3)
                dry = await migrate(scratch)
                # Every published agent against the new release (phase 3), on the migrated copy
                # before it is dropped. Only after a clean migrate: a copy the new release did not
                # migrate is not what the upgrade would leave.
                if compatibility is not None and dry.failure is None:
                    if dry.release is None:
                        report["compatibility"] = {"checked": False}
                    else:
                        found = await compatibility(scratch_conninfo, to_version, dry.release)
                        report["compatibility"] = {"checked": True, **found}
                # 5a. Before the copy goes: it is the only migrated copy of the install's rows
                # that will ever exist on the target release.
                t0 = asyncio.get_running_loop().time()
                workflows, checked = await _published_definitions(
                    check_workflows, scratch_conninfo, dry
                )
                durations["published_definitions_seconds"] = round(
                    asyncio.get_running_loop().time() - t0, 3
                )
            finally:
                # Blocking on purpose: an `await` here is a point a second cancellation could
                # interrupt, and this is the one step that must finish. A failed drop is
                # recorded and raised after the row is closed, never swallowed.
                try:
                    drop_scratch(conninfo, scratch)
                    report["scratch_dropped"] = not scratch_exists(conninfo, scratch)
                except UpgradeCheckError as stuck:
                    report["scratch_dropped"] = False
                    report["scratch_drop_error"] = str(stuck)

            durations["migrate_seconds"] = dry.seconds
            report["modules"] = dry.modules
            report["failure"] = dry.failure
            report["guard_findings"] = dry.guard_findings
            report["module_edge_findings"] = dry.module_edge_findings
            sql_text = dry.offline_sql
            (out / OFFLINE_SQL_NAME).write_text(sql_text)
            report["offline_sql"] = {
                "path": str(out / OFFLINE_SQL_NAME),
                "sha256": hashlib.sha256(sql_text.encode()).hexdigest(),
                "bytes": len(sql_text.encode()),
                "unavailable": dry.offline_sql_unavailable,
            }
            report["workflows"] = workflows
            code, summary = _verdict(dry)
            agents = (report.get("compatibility") or {}).get("agents") or []
            if agents:
                summary += (
                    f"; {len(agents)} published agent version finding(s) need a tool or an engine "
                    f"the new release lacks"
                )
            if code is None and compatibility is not None:
                # A step that could not look is said in the one line an operator reads, never
                # left to a flag in the report: a silent summary would read as "every published
                # agent is fine on the new release".
                compat = report.get("compatibility") or {}
                if compat.get("checked") is not True:
                    summary += "; published agents were not checked"
                elif compat.get("engines_checked") is not True:
                    summary += "; published agents' engines were not checked"
            if code is None:
                # Only on a verdict of its own: a refusal's summary is the one sentence that says
                # why, it is the text an operator reads first, and a clause about a step that was
                # skipped **because** of that refusal belongs nowhere near it.
                #
                # And always when the step ran, not only when it found a problem: the one state
                # that exists today is "no problems, every test not run", and a summary that went
                # quiet for it would say a check proved something it did not.
                if checked is None:
                    summary = f"{summary}; published definitions were not checked"
                else:
                    summary = f"{summary}; {summarise(checked)}"
            report["summary"] = summary
            if code is not None:
                raise UpgradeCheckRefused(code, summary, report)
            result = "ok"
        except UpgradeCheckRefused as refused:
            refusal = refused
        except (asyncio.CancelledError, KeyboardInterrupt) as stopped:
            result = "interrupted"
            report["summary"] = "interrupted"
            report["notes"] = list(getattr(stopped, "__notes__", []))
            raise
        except UpgradeCheckError as failed:
            report["summary"] = str(failed)
            report["notes"] = list(getattr(failed, "__notes__", []))
            raise
        finally:
            if report.get("scratch_dropped") is False and result == "ok":
                # A check that could not clean up did not finish: never recorded as a pass, so
                # `upgrade` cannot act on it while the copy is still on the volume.
                result = "failed"
                report["summary"] = f"{scratch} could not be dropped"
            report["result"] = result
            (out / REPORT_NAME).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
            # Shielded: an interrupted check still closes its row, so it reads as interrupted
            # rather than as "started, never finished".
            await asyncio.shield(
                _record(
                    engine,
                    _CLOSE_RECORD,
                    {
                        "id": record_id,
                        "finished_at": max(clock(), started_at),
                        "result": result,
                        "report": json.dumps(report),
                    },
                )
            )
    finally:
        lock.close()
        await engine.dispose()

    if report.get("scratch_dropped") is False:
        raise UpgradeCheckError(f"{scratch} could not be dropped; drop it by hand")
    if refusal is not None:
        raise refusal
    return UpgradeCheckResult(record_id=record_id, scratch_database=scratch, report=report)


#: The label docker/metadata-action writes on every published image: the git tag it was built from.
VERSION_LABEL = "org.opencontainers.image.version"

Runner = Callable[[list[str]], "subprocess.CompletedProcess[str]"]


def _run_docker(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - a fixed program, an image reference checked by docker
        argv, capture_output=True, text=True, check=False, timeout=1800
    )


def _same_release(label: str, to_version: str) -> bool:
    """Tags are written ``v0.3.0`` and versions ``0.3.0``; either spelling names one release."""
    return label.removeprefix("v") == to_version.removeprefix("v")


def resolve_image(ref: str, to_version: str, run: Runner = _run_docker) -> dict[str, str]:
    """``ref`` pinned to its immutable image id, and proven to be the release ``--to`` names.

    A tag can be moved after the check passes, so the check runs -- and records -- the image
    **id** (the content digest of its configuration), and ``upgrade`` is to run exactly that id.
    The registry digest is recorded beside it when the image came from a registry. The image's
    own ``org.opencontainers.image.version`` label must name ``--to``: an image of another
    release, or one with no label, is refused rather than checked under the wrong name.
    """
    inspected = run(["docker", "image", "inspect", ref])
    if inspected.returncode != 0:
        pulled = run(["docker", "pull", "--quiet", ref])
        if pulled.returncode != 0:
            raise UpgradeCheckError(f"{ref}: not present and could not be pulled")
        inspected = run(["docker", "image", "inspect", ref])
        if inspected.returncode != 0:
            raise UpgradeCheckError(f"{ref}: pulled but cannot be inspected")
    try:
        (body,) = json.loads(inspected.stdout)
        image_id = str(body["Id"])
        digests = [str(d) for d in body.get("RepoDigests") or []]
        labels = (body.get("Config") or {}).get("Labels") or {}
    except (ValueError, KeyError, TypeError):
        raise UpgradeCheckError(f"{ref}: unreadable image inspection") from None
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise UpgradeCheckError(f"{ref}: image id {image_id!r} is not a content digest")
    label = str(labels.get(VERSION_LABEL) or "")
    if not label:
        raise UpgradeCheckError(
            f"{ref} carries no {VERSION_LABEL} label, so nothing says which release it is"
        )
    if not _same_release(label, to_version):
        raise UpgradeCheckError(f"{ref} is release {label!r}, not --to {to_version!r}")
    return {
        "ref": ref,
        "id": image_id,
        "repo_digest": digests[0] if digests else "",
        "version": label,
    }


def default_image(to_version: str) -> str:
    """The published image of ``to_version``; ``--image`` names another (a local build)."""
    return f"{DEFAULT_IMAGE}:{checked_version(to_version)}"
