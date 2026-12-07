# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin upgrade-check`` on a disposable install, driven from the host (oaf-api#135).

**Where these run, and why it is the host.** ``upgrade-check`` takes ``oaf_maint``, which the
operator holds and no service can reach (ADR 0010 point 7a; the route ruled on oaf-api#134, item
(c): host tools, the master-key volume through a one-shot read-only helper container). So the
command here is ``oaf-admin`` run as a process on the host, through the same ``Operator`` the
backup install tests use (``test_backup_on_install.py``): the operator's credential in that one
command's environment, ``pg_dump``/``pg_restore`` from the database service's pinned image, the
master-key directory a fresh read-only copy of the volume.

**What "the next release" is.** The new release's migrations exist only in its image, so the check
runs them in a throwaway container of the target image. These tests build that image locally from
the api image under test (``OAF_SMOKE_IMAGE``) with ``upgrade_images/``: ``next-good`` adds one
revision the guard accepts, ``broken-migration`` one that creates a table and then fails, and
``guard-break`` one that applies cleanly and leaves a table the guard has no pin for. Each is
tagged ``oaf-smoke-*`` with this run's own suffix and removed after the module.

**Every database fact is read independently of the command**, as the cluster administrator: the
scratch databases on the cluster, the live database's rows, the maintenance records. What the
command says about itself (``report.json``, its exit status) is asserted too, and never instead.

**Nothing secret reaches an argument or an assertion message.** Messages name codes, modules,
counts and database names; quoted stderr is ``oaf-admin``'s, which carries no credential by
construction (``UpgradeCheckError``).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg
import pytest
from psycopg import sql

from oaf_api.db.guard.coverage import shipped_modules
from oaf_api.m17_setup.commands.upgrade import NEW_BOOTSTRAP_FIRST, REPORT_NAME, SPACE_MARGIN
from tests.commands.conftest import (
    COMPOSE_ENV,
    IMAGE_ENV,
    POSTGRES_DATA,
    PROJECT_PREFIX,
    Install,
    _docker,
    _override_for,
    _required,
)
from tests.commands.test_backup_on_install import Operator, fresh_keys

pytestmark = pytest.mark.install

UPGRADE_IMAGES = Path(__file__).parent / "upgrade_images"
#: The previous release's compose file, as it shipped: its own published images, by digest, and
#: nothing substituted; and that release's oaf-api version. ``.github/workflows/install.yml`` finds
#: both by the glue release gate's rule (glue#36): the newest glue commit whose ``release.yaml``
#: pins an earlier oaf-api than its head.
PREV_COMPOSE_ENV = "OAF_SMOKE_PREV_COMPOSE"
PREV_VERSION_ENV = "OAF_SMOKE_PREV_API_VERSION"
#: The first release whose bootstrap makes ``oaf_maint`` a member of every owner role (ADR 0010
#: point 7a, oaf-api#134). An install of any earlier one is the state the check first met on a real
#: install (the Phase 1 exit run): the check must refuse there until the new bootstrap has run.
MAINT_MEMBERSHIPS_FROM = (0, 7, 0)
#: The first release whose bootstrap creates this release's whole roster: the phase 2 roles
#: (oaf-api#368, in 0.8.0). An install of any earlier one lacks them, so the check's role findings
#: are not empty and it refuses until the new bootstrap has run, as it does before the memberships
#: (oaf-api#401: 0.7.x installs).
ROSTER_FROM = (0, 8, 0)
#: The one table the check writes in the live database, by contract: the history of the commands
#: themselves (M17 section 2b, ruling 6 on oaf-api#352). Excluded from the row checksum and
#: asserted on separately, row by row.
RECORDS = "m17_setup.maintenance_records"


@pytest.fixture
def previous_install(tmp_path: Path) -> Iterator[Install]:
    """An install of the previous release, torn down with its volumes and checked gone.

    **No override**: every service runs the image that release published, so its bootstrap made
    the roles and its migrations made the database -- the install an operator upgrading from it
    has. ``image`` is the api image under test only because the harness's volume probe runs it.
    """
    compose_file = Path(_required(PREV_COMPOSE_ENV, "previous release's compose file"))
    image = _required(IMAGE_ENV, "api image")
    if not compose_file.is_file():
        raise pytest.UsageError(f"{PREV_COMPOSE_ENV}={compose_file} is not a file")
    old = Install(
        project=f"{PROJECT_PREFIX}{uuid.uuid4().hex[:8]}", compose_file=compose_file, image=image
    )
    services = old.config().get("services")
    assert isinstance(services, dict)
    assert not any(
        isinstance(body, dict) and body.get("image") == image for body in services.values()
    ), f"{PREV_COMPOSE_ENV} runs the image under test, so it is not the previous release"
    try:
        yield old
    finally:
        old.down()
        assert old.containers() == [], f"{old.project}: containers left behind"
        assert old.volumes() == [], f"{old.project}: volumes left behind"


# --- the next release's images --------------------------------------------------------------


@pytest.fixture(scope="module")
def next_release() -> Iterator[Callable[[str], str]]:
    """``kind -> image tag``: the next release of the api image under test, built on first use.

    The ``org.opencontainers.image.version`` label is the kind itself, which is what ``--to``
    names. Tags carry this module's own suffix, because the runner is shared and an
    ``oaf-smoke-api:next-good`` another run built may be a different base.
    """
    base = _required(IMAGE_ENV, "api image")
    suffix = uuid.uuid4().hex[:8]
    built: dict[str, str] = {}

    def build(kind: str) -> str:
        if kind not in built:
            tag = f"oaf-smoke-api-upgrade:{kind}-{suffix}"
            done = subprocess.run(  # noqa: S603 - a fixed program and generated names
                [
                    "docker",
                    "build",
                    "--quiet",
                    "--build-arg",
                    f"BASE={base}",
                    "--build-arg",
                    f"KIND={kind}",
                    "--build-arg",
                    f"VERSION={kind}",
                    "-t",
                    tag,
                    str(UPGRADE_IMAGES),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=900,
            )
            assert done.returncode == 0, f"building {tag} failed: {done.stderr[-800:]}"
            built[kind] = tag
        return built[kind]

    try:
        yield build
    finally:
        for tag in built.values():
            _docker("image", "rm", "-f", tag, check=False)


def image_id(tag: str) -> str:
    return _docker("image", "inspect", "-f", "{{.Id}}", tag).stdout.strip()


# --- the operator, with what upgrade-check needs beyond backup --------------------------------


@dataclass
class Check:
    """One ``upgrade-check`` run: what the process said, and the report it wrote."""

    done: subprocess.CompletedProcess[str]
    out: Path

    @property
    def report(self) -> dict[str, Any]:
        path = self.out / REPORT_NAME
        assert path.is_file(), (
            f"no {REPORT_NAME}; oaf-admin exited {self.done.returncode}: {self.done.stderr[-600:]}"
        )
        body: dict[str, Any] = json.loads(path.read_text())
        return body


class UpgradeOperator:
    """``Operator`` plus the four facts ``upgrade-check`` takes about the install, each found
    from the running project: the network Postgres is on, its name there, the container to measure
    free space in, and the secrets volume the migrate step's password file lives on."""

    def __init__(self, install: Install, root: Path) -> None:
        self.install = install
        self.operator = Operator(install, root)
        self.db_service = install.postgres_service()
        ids = install._compose("ps", "-q", self.db_service).stdout.split()
        assert len(ids) == 1, f"{len(ids)} running containers of {self.db_service}"
        self.db_container = ids[0]
        networks = _docker(
            "inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}", ids[0]
        ).stdout.split()
        assert len(networks) == 1, f"{self.db_service} is on {networks}, expected one network"
        self.network = networks[0]
        # The volume behind the vault service's password file is the secrets volume; the migrate
        # step's own `oaf_owner.password` sits at its root beside it (ADR 0010 point 7).
        vault = next(
            name
            for name, body in (install.config().get("services") or {}).items()  # type: ignore[union-attr]
            if isinstance(body, dict)
            and "OAF_VAULT_SERVICE_PASSWORD_FILE" in (body.get("environment") or {})
        )
        env = install.service_body(vault)["environment"]
        assert isinstance(env, dict)
        key, _ = install.volume_behind(vault, str(env["OAF_VAULT_SERVICE_PASSWORD_FILE"]))
        self.secrets_volume = install.volume_name(key)
        self.root = root
        self._runs = 0

    def superuser(self) -> psycopg.Connection:
        return self.operator.superuser()

    def check(self, image: str, to: str) -> Check:
        """``oaf-admin upgrade-check`` as the operator runs it, against ``image`` as ``--to``."""
        self._runs += 1
        out = self.root / f"check-{self._runs}"
        keys = fresh_keys(self.install, self.operator, f"keys-{self._runs}")
        done = self.operator.oaf_admin(
            "upgrade-check",
            "--to",
            to,
            "--out",
            str(out),
            "--image",
            image,
            "--network",
            self.network,
            "--secrets-volume",
            self.secrets_volume,
            "--db-host",
            self.db_service,
            "--db-port",
            self.operator.port,
            "--postgres-container",
            self.db_container,
            keys_dir=keys,
        )
        return Check(done=done, out=out)

    # --- facts read as the cluster administrator, never from the command ---------------------

    def scratch_databases(self) -> set[str]:
        with self.superuser() as conn:
            rows = conn.execute(
                "SELECT datname FROM pg_database WHERE datname LIKE 'oaf\\_dryrun\\_%'"
            ).fetchall()
        return {str(r[0]) for r in rows}

    def records(self) -> list[dict[str, Any]]:
        with self.superuser() as conn:
            rows = conn.execute(
                "SELECT id::text, kind, result, to_version, report FROM " + RECORDS + " ORDER BY "
                "started_at, id"
            ).fetchall()
        return [
            {"id": r[0], "kind": r[1], "result": r[2], "to_version": r[3], "report": r[4]}
            for r in rows
        ]

    def checksum(self) -> dict[str, str]:
        """``{table: count and md5 of its rows in a fixed order}``, every table of every
        non-system schema of the live database except ``RECORDS``. As the cluster administrator,
        so row-level security hides nothing."""
        out: dict[str, str] = {}
        with self.superuser() as conn:
            tables = conn.execute(
                "SELECT n.nspname, c.relname FROM pg_class c"
                " JOIN pg_namespace n ON n.oid = c.relnamespace"
                " WHERE c.relkind IN ('r', 'p')"
                " AND n.nspname NOT IN ('pg_catalog', 'information_schema')"
                " AND n.nspname NOT LIKE 'pg\\_%' ORDER BY 1, 2"
            ).fetchall()
            for schema, table in tables:
                if f"{schema}.{table}" == RECORDS:
                    continue
                row = conn.execute(
                    sql.SQL(
                        "SELECT count(*),"
                        " md5(coalesce(string_agg(t::text, E'\\n' ORDER BY t::text), ''))"
                        " FROM {}.{} AS t"
                    ).format(sql.Identifier(schema), sql.Identifier(table))
                ).fetchone()
                assert row is not None
                out[f"{schema}.{table}"] = f"{row[0]}:{row[1]}"
        return out

    def schema(self) -> str:
        """The live database's whole schema as ``pg_dump --schema-only`` writes it: every
        schema, table, column, index, constraint, function, trigger, policy, owner, grant and
        comment. Through the harness's ``pg_dump`` stand-in, as the cluster administrator.

        ``\\restrict``/``\\unrestrict`` lines are dropped: recent ``pg_dump`` releases write a
        random key there on every run, which is not schema.
        """
        op = self.operator
        env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        env.update(
            PGHOST=op.host,
            PGPORT=op.port,
            PGUSER="postgres",
            PGDATABASE=op.dbname,
            PGPASSWORD=op._su_pw.strip(),
        )
        done = subprocess.run(  # noqa: S603 - the harness's own stand-in
            [str(op.shims / "pg_dump"), "--schema-only"],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
            env=env,
            stdin=subprocess.DEVNULL,
        )
        assert done.returncode == 0, f"pg_dump exited {done.returncode}: {done.stderr[:300]}"
        lines = [
            ln
            for ln in done.stdout.splitlines()
            if not ln.startswith(("\\restrict", "\\unrestrict"))
        ]
        assert any(ln.startswith("CREATE TABLE ") for ln in lines), "the schema dump is empty"
        return "\n".join(lines)

    def quiesce(self) -> None:
        """Stop every service but the database, so the check is the only thing that could write
        to it. The command needs none of them: it reaches Postgres and the volumes directly."""
        services = [
            name
            for name in (self.install.config().get("services") or {})  # type: ignore[union-attr]
            if name != self.db_service
        ]
        self.install._compose("stop", *services)


class DdlLog:
    """The database server's own record of every ``CREATE DATABASE`` and ``DROP DATABASE`` for
    the scratch prefix, from its log, while a block runs.

    **Durable, unlike a poll**: a copy created and dropped between two looks at ``pg_database``
    leaves no trace there, while the server logs each statement as it receives it. ``_up`` turns on
    ``log_statement = 'ddl'`` for the cluster (a setting, not data or schema: nothing the live
    checksums read). A logged ``CREATE`` is proof the copy was asked for on the real cluster, and
    ``pg_database`` read afterwards says whether it is still there.
    """

    _STATEMENT = re.compile(r'statement: (CREATE|DROP) DATABASE (?:IF EXISTS )?"?(oaf_dryrun_\w+)')

    def __init__(self, operator: UpgradeOperator) -> None:
        self.operator = operator
        self.created: list[str] = []
        self.dropped: list[str] = []

    def _lines(self) -> list[str]:
        done = _docker("logs", self.operator.db_container)
        return (done.stdout + done.stderr).splitlines()

    def __enter__(self) -> DdlLog:
        self._start = len(self._lines())
        return self

    def __exit__(self, *exc: object) -> None:
        for line in self._lines()[self._start :]:
            found = self._STATEMENT.search(line)
            if found:
                (self.created if found[1] == "CREATE" else self.dropped).append(found[2])


def _up(install: Install, root: Path) -> UpgradeOperator:
    assert install.up().returncode == 0
    operator = UpgradeOperator(install, root)
    # A first master key and its confirmed sealed backup, as M17's first run leaves the install:
    # the backup the check takes then has real key rows to carry, and the live database real rows.
    key_id = operator.operator.seed_first_key(operator.operator.operator_session())
    install.push_volume(operator.operator.seed_dir, operator.operator.keys_volume)
    assert key_id
    with operator.superuser() as conn:
        conn.execute("ALTER SYSTEM SET log_statement = 'ddl'")
        conn.execute("SELECT pg_reload_conf()")
    # The instrument, controlled before it is used: a scratch-named create and drop by hand must
    # both show up, or an empty log below would mean nothing.
    probe = f"oaf_dryrun_00000000000000_{uuid.uuid4().hex[:8]}"
    for _ in range(20):
        with DdlLog(operator) as log, operator.superuser() as conn:
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(probe)))
            conn.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(probe)))
        if log.created == [probe] and log.dropped == [probe]:
            break
        time.sleep(0.5)  # the reload is asynchronous
    else:
        raise AssertionError("the server log does not record CREATE/DROP DATABASE")
    return operator


def _containers_of(tag: str) -> list[str]:
    return _docker("ps", "-a", "-q", "--filter", f"ancestor={tag}").stdout.split()


# --- the four tests oaf-api#135's Done-when names ---------------------------------------------


def test_upgrade_check_refuses_when_disk_short(
    install: Install, operator_dir: Path, next_release: Callable[[str], str]
) -> None:
    """ADR 0010 point 8: free space on the database volume must be at least the database's size
    plus 20 %, measured where the volume is mounted, and a check short of it **refuses before
    writing anything** -- no backup, no scratch database.

    **The database volume is a size-limited one**, so "short" is a real state of the volume and
    not a substituted number: the install's own Postgres data volume, backed by a ``tmpfs`` of a
    fixed size (the one change to the install, and only to where the volume's bytes live), then a
    ballast file on it leaves free space **between** the database's size and that size plus the
    margin. Between, so a check that compared against the size alone would proceed and fail this.

    **Its own control is in the same test**: with the ballast cut back so free space clears the
    margin, the same check on the same volume gets past the space step and takes its backup.

    "No scratch database" is read from the server's log (``DdlLog``): no ``CREATE DATABASE`` for
    the prefix was received during the refused run.
    """
    db = install.postgres_service()
    key, rel = install.volume_behind(db, POSTGRES_DATA)
    assert rel == "", f"{db} mounts part of a volume at {POSTGRES_DATA}"
    override = operator_dir / "pgdata-tmpfs.yaml"
    override.write_text(
        "volumes:\n"
        f"  {key}:\n"
        "    driver_opts:\n"
        "      type: tmpfs\n"
        "      device: tmpfs\n"
        '      o: "size=512m"\n'
    )
    sized = install.with_plant(override)
    operator = _up(sized, operator_dir)

    def free_bytes() -> int:
        out = _docker("exec", operator.db_container, "df", "-P", "-k", POSTGRES_DATA).stdout
        return int(out.splitlines()[1].split()[3]) * 1024

    def database_bytes() -> int:
        with operator.superuser() as conn:
            row = conn.execute("SELECT pg_database_size(current_database())").fetchone()
        assert row is not None
        return int(row[0])

    def ballast(n: int) -> None:
        _docker(
            "exec",
            operator.db_container,
            "sh",
            "-c",
            f"rm -f {POSTGRES_DATA}/oaf-smoke-ballast && "
            f"head -c {n} /dev/zero > {POSTGRES_DATA}/oaf-smoke-ballast",
        )

    size = database_bytes()
    # Free space left at the size plus half the margin: short of the margin, not of the size.
    ballast(free_bytes() - int(size * (1 + (SPACE_MARGIN - 1) / 2)))
    tag = next_release("next-good")
    records_before = operator.records()
    with DdlLog(operator) as log:
        short = operator.check(tag, "next-good")

    assert short.done.returncode == 2, (
        f"oaf-admin exited {short.done.returncode}: {short.done.stderr[-600:]}"
    )
    assert "upgrade.insufficient_space" in short.done.stderr
    space = short.report["space"]
    # The premise, from the command's own measurement: free is short of the margin and not of the
    # size, so it is the margin that refused.
    assert space["database_bytes"] <= space["free_bytes"] < space["required_bytes"], space
    # Nothing written: no backup on disk, no backup record, no scratch database asked for.
    assert not (short.out / "backup").exists(), "a backup was taken before the space check"
    added = [r for r in operator.records() if r not in records_before]
    assert [(r["kind"], r["result"]) for r in added] == [("upgrade_check", "failed")], added
    assert log.created == [], f"the server was asked to create {log.created}"
    assert "scratch_dropped" not in short.report, "the report says a copy was made and dropped"
    assert operator.scratch_databases() == set()

    # The control: the same volume with room to spare, and the check gets past the space step.
    ballast(0)
    with DdlLog(operator):
        roomy = operator.check(tag, "next-good")
    report = roomy.report
    assert report["space"]["free_bytes"] >= report["space"]["required_bytes"], report["space"]
    assert "backup" in report, f"the check did not take its backup: {report.get('summary')}"
    assert (roomy.out / "backup").is_dir()


def test_upgrade_check_never_touches_live_database(
    install: Install, operator_dir: Path, next_release: Callable[[str], str]
) -> None:
    """ADR 0010 point 8: the dry run happens on a restored copy; the live database is read, never
    changed. **The pass condition is a checksum of the live database's rows before and after,
    and equal** (oaf-api#135's Done-when). Rows are not all a migration can change, so the
    schema is compared too: ``pg_dump --schema-only`` of the live database before and after,
    equal -- indexes, constraints, functions, owners, grants and comments included.

    The one table excluded from the row checksum is the contract's own history of the commands
    (``RECORDS``); what the check added there is asserted row by row instead: one ``backup`` and
    one ``upgrade_check``, both ``ok``, and nothing else.

    **The check must have really run for equal to mean anything**: it passes, every shipped
    module migrated in the scratch copy, and the server logged creating exactly that copy (see
    ``DdlLog``) -- an aborted check would also leave the live database alone.
    """
    operator = _up(install, operator_dir)
    tag = next_release("next-good")
    operator.quiesce()
    before = operator.checksum()
    schema_before = operator.schema()
    # The instruments hold still with nothing running: otherwise a difference below would be noise.
    time.sleep(3)
    assert operator.checksum() == before, "the live checksum moves with the check not running"
    assert operator.schema() == schema_before, "the live schema dump moves on its own"
    records_before = operator.records()

    with DdlLog(operator) as log:
        check = operator.check(tag, "next-good")

    after = operator.checksum()
    changed = sorted(t for t in before.keys() | after.keys() if before.get(t) != after.get(t))
    assert after == before, f"the live database's rows changed: {changed}"
    schema_after = operator.schema()
    assert schema_after == schema_before, (
        "the live database's schema changed: "
        + "; ".join(sorted(set(schema_after.splitlines()) ^ set(schema_before.splitlines())))[:800]
    )
    assert check.done.returncode == 0, (
        f"oaf-admin exited {check.done.returncode}: {check.done.stderr[-600:]}"
    )

    report = check.report
    assert report["result"] == "ok"
    assert [m["module"] for m in report["modules"]] == shipped_modules()
    assert all(m["ok"] for m in report["modules"]), report["modules"]
    assert log.created == [report["scratch_database"]], f"copies created: {log.created}"
    assert report["image"]["id"] == image_id(tag), "the check ran an image other than --image"
    added = [r for r in operator.records() if r not in records_before]
    assert sorted((r["kind"], r["result"]) for r in added) == [
        ("backup", "ok"),
        ("upgrade_check", "ok"),
    ], added

    # The negative controls for the instruments: one changed row changes the checksum, and one
    # new index -- on the table the row checksum excludes -- changes the schema dump.
    with operator.superuser() as conn:
        conn.execute("UPDATE m01_identity.users SET name = name || ' (changed)'")
        conn.execute(f"CREATE INDEX oaf_smoke_control ON {RECORDS} (kind)")
    assert operator.checksum() != before, "the checksum cannot see a changed row"
    assert operator.schema() != schema_before, "the schema dump cannot see a new index"


def test_upgrade_check_always_drops_scratch_database(
    install: Install, operator_dir: Path, next_release: Callable[[str], str]
) -> None:
    """ADR 0010 point 8: the scratch database is dropped on every exit path -- **including when
    the migration fails midway**, which is when a half-migrated copy is left to drop.

    The server's log shows each copy **created** during the run (``DdlLog``, durable where a poll
    could miss a quick create and drop), so its absence from ``pg_database`` afterwards is a drop
    and not a copy that was never made. The failing run is the ``broken-migration`` image:
    every module before the last commits, then the last fails part-way. The passing run follows on
    the same install, so both exits are covered and the second also shows the first left nothing
    in its way. No container of either image is left either.
    """
    operator = _up(install, operator_dir)
    broken = next_release("broken-migration")
    good = next_release("next-good")

    with DdlLog(operator) as log:
        failed = operator.check(broken, "broken-migration")
    # The claim first, read from the cluster: the copy existed during the run and is gone now.
    left = operator.scratch_databases()
    report = failed.report
    assert log.created == [report["scratch_database"]], f"copies created: {log.created}"
    assert left == set(), f"a scratch database was left after a failure: {left}"
    assert failed.done.returncode == 2, (
        f"oaf-admin exited {failed.done.returncode}: {failed.done.stderr[-600:]}"
    )
    # Midway, measured: earlier modules committed in the copy before the last one failed.
    committed = [m["module"] for m in report["modules"] if m["ok"]]
    assert committed == shipped_modules()[:-1], report["modules"]
    assert report["failure"]["module"] == shipped_modules()[-1], report["failure"]
    assert report["scratch_dropped"] is True
    assert _containers_of(broken) == []

    with DdlLog(operator) as log:
        passed = operator.check(good, "next-good")
    left = operator.scratch_databases()
    assert log.created == [passed.report["scratch_database"]], f"copies created: {log.created}"
    assert passed.report["scratch_database"] != report["scratch_database"]
    assert left == set(), f"a scratch database was left after a pass: {left}"
    assert passed.done.returncode == 0, (
        f"oaf-admin exited {passed.done.returncode}: {passed.done.stderr[-600:]}"
    )
    assert _containers_of(good) == []


def test_upgrade_check_reports_what_would_break(
    install: Install, operator_dir: Path, next_release: Callable[[str], str]
) -> None:
    """Contract M17 section 2b: the check reports what the upgrade would break, in the record the
    operator reads (and ``upgrade`` will refuse on), not only on stderr.

    Two ways a next release breaks, each its own code (ruling 4 on oaf-api#352):

    * ``broken-migration``: a statement fails in the last module -> ``upgrade.dry_run_failed``,
      naming the module, the failing statement and the database's error;
    * ``guard-break``: every statement applies and leaves a table no pin covers ->
      ``upgrade.guard_failed``, naming the table.

    Each is asserted in the ``maintenance_records`` row, read as the cluster administrator, and
    in ``report.json``, which must be the same object. No credential is in either.
    """
    operator = _up(install, operator_dir)
    last = shipped_modules()[-1]
    secrets = [operator.operator._maint_pw, operator.operator._su_pw.strip()]

    def recorded(check: Check) -> dict[str, Any]:
        rows = [
            r
            for r in operator.records()
            if r["kind"] == "upgrade_check"
            and (r["report"] or {}).get("scratch_database") == check.report["scratch_database"]
        ]
        assert len(rows) == 1, f"{len(rows)} records for this check"
        assert rows[0]["report"] == check.report, "report.json is not what was recorded"
        text = json.dumps(rows[0]["report"])
        assert not any(s and s in text for s in secrets), "a credential is in the record"
        return rows[0]

    broken = operator.check(next_release("broken-migration"), "broken-migration")
    assert broken.done.returncode == 2, (
        f"oaf-admin exited {broken.done.returncode}: {broken.done.stderr[-600:]}"
    )
    assert "upgrade.dry_run_failed" in broken.done.stderr
    row = recorded(broken)
    assert (row["result"], row["to_version"]) == ("failed", "broken-migration")
    failure = row["report"]["failure"]
    assert (failure["step"], failure["module"]) == ("migrate", last), failure
    # The planted statement and the database's own error, as `oaf-migrate` reported them.
    assert "SELECT 1 / 0" in failure["detail"], failure["detail"]
    assert "division by zero" in failure["detail"], failure["detail"]

    guard = operator.check(next_release("guard-break"), "guard-break")
    assert guard.done.returncode == 2, (
        f"oaf-admin exited {guard.done.returncode}: {guard.done.stderr[-600:]}"
    )
    assert "upgrade.guard_failed" in guard.done.stderr
    row = recorded(guard)
    assert (row["result"], row["to_version"]) == ("failed", "guard-break")
    named = json.dumps(
        [row["report"].get("failure"), row["report"]["guard_findings"]], sort_keys=True
    )
    assert "oaf_smoke_unpinned" in named, named


def test_upgrade_check_on_the_previous_release(
    previous_install: Install,
    operator_dir: Path,
    tmp_path: Path,
    next_release: Callable[[str], str],
) -> None:
    """The upgrade the release gate runs (glue#146): an install of the previous release, its
    backup restored and the new release's migrations dry-run on it.

    **The backup is of that release's database, taken by this command.** Releases before 0.7.0
    ship no ``oaf-admin backup`` (their ``oaf-admin`` has ``first-boot`` and ``setup-link`` only),
    so no archive made by their own command exists to restore; the dump is ``pg_dump`` of the
    database their bootstrap and migrations made, with the install's own Postgres image.

    **Before the new release's bootstrap**, before ``ROSTER_FROM``, the check refuses -- before
    the backup, with no scratch copy -- naming the role finding and the remedy. Before this was read
    up front the check got as far as the restore, and the restore stopped at the first object handed
    to an owner role ``oaf_maint`` was not yet a member of (``must be able to SET ROLE``), reported
    as nothing but ``psql exited 3``. **After it**, run as the refusal says -- the new release's
    ``bootstrap`` service from its compose file, on this install's project -- the same check passes:
    the backup an older release's database gave is restored into the scratch copy and migrated, and
    the guard is clean.
    """
    install = previous_install
    assert install.up().returncode == 0, install.logs(install.bootstrap_service())[-600:]
    operator = UpgradeOperator(install, operator_dir)
    tag = next_release("next-good")

    prev_version = _required(PREV_VERSION_ENV, "previous release's oaf-api version")
    parts = re.findall(r"\d+", prev_version)[:3]
    assert len(parts) == 3, f"{PREV_VERSION_ENV}={prev_version!r} is not a version"
    version = tuple(int(x) for x in parts)
    # Either gap leaves ``oaf_maint``'s membership set short, which is the finding asserted below.
    needs_new_bootstrap = version < MAINT_MEMBERSHIPS_FROM or version < ROSTER_FROM

    refused = operator.check(tag, "next-good")
    if not needs_new_bootstrap:
        # A previous release that already grants the memberships: the role check finds nothing,
        # and the check must pass before any bootstrap. Still a real upgrade from that release.
        assert refused.done.returncode == 0, (
            f"oaf-admin exited {refused.done.returncode}: {refused.done.stderr[-600:]}"
        )
        assert refused.report["role_findings"] == []
        assert refused.report["result"] == "ok"
        return
    assert refused.done.returncode == 2, (
        f"oaf-admin exited {refused.done.returncode}: {refused.done.stderr[-600:]}"
    )
    assert "upgrade.dry_run_failed" in refused.done.stderr
    assert NEW_BOOTSTRAP_FIRST in refused.done.stderr
    report = refused.report
    assert any(f.startswith("role oaf_maint: member of ") for f in report["role_findings"]), report[
        "role_findings"
    ]
    assert "backup" not in report and operator.scratch_databases() == set()

    # The remedy as the refusal states it: the new release's compose file, this install's project.
    image = _required(IMAGE_ENV, "api image")
    new = Install(
        project=install.project,
        compose_file=Path(_required(COMPOSE_ENV, "compose file")),
        image=image,
    )
    new.override = _override_for(new, image, tmp_path)
    try:
        # `--no-deps`: the database is already up, and recreating it would move the address the
        # operator's tools hold. What runs is exactly the bootstrap service, with its volumes.
        done = new._compose("run", "--rm", "--no-deps", new.bootstrap_service(), check=False)
        assert done.returncode == 0, f"the new release's bootstrap failed: {done.stderr[-600:]}"

        passed = operator.check(tag, "next-good")
        assert passed.done.returncode == 0, (
            f"oaf-admin exited {passed.done.returncode}: {passed.done.stderr[-600:]}"
        )
        report = passed.report
        assert report["result"] == "ok"
        assert report["role_findings"] == []
        assert [m["module"] for m in report["modules"]] == shipped_modules()
        assert all(m["ok"] for m in report["modules"]), report["modules"]
        assert report["guard_findings"] == [], report["guard_findings"]
        assert operator.scratch_databases() == set()
    finally:
        # Its compose file may declare what the previous one does not (a volume of a service
        # added since), which the fixture's `down` with the previous file would not remove.
        new.down()
