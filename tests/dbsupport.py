# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A real Postgres 16 for the database tests: ``OAF_TEST_DATABASE_URL`` (a superuser, yours alone).

Used by ``tests/db``, ``tests/contract`` and ``tests/m03``.

Roles are cluster-wide, so one install (the roster, bootstrapped once) is shared by the session and
every test works on its own database copied from a migrated template. Tests that need the cluster
without the roster tear the install down; the next test that needs it builds it again. Everything
created here is named ``t5_*`` (databases, extra roles) or is the roster, and is dropped at the end.

Without the variable the tests skip, except under ``CI``, where a missing database is a failure.
Loaded once for the whole run as a plugin of the root ``conftest.py``, so every directory shares
one install.
"""

import io
import json
import os
import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
import sqlalchemy as sa
from psycopg import sql
from sqlalchemy.engine import Connection, make_url
from sqlalchemy.pool import NullPool

from oaf_api.db.bootstrap import apply_database_grants, bootstrap, roster
from oaf_api.db.guard.manifest import ROLES
from oaf_api.db.guard.migration_text import module_scripts
from oaf_api.db.migrations import MIGRATION_ORDER, MIGRATION_PACKAGES
from tests.admission_file import write_admission_password


def _admin_url() -> str:
    """This process's cluster: ``OAF_TEST_DATABASE_URL``, or one of ``OAF_TEST_DATABASE_URLS``.

    Roles are cluster-wide and the fixtures drop and rebuild the roster, so two pytest processes
    sharing one cluster tear each other's world down (measured: 16 failed / 39 errors, oaf-api
    5 Nov). A parallel run (``pytest -n N``) therefore gets one cluster PER WORKER: worker ``gwK``
    takes the K-th URL of the comma-separated ``OAF_TEST_DATABASE_URLS``. A worker with no URL of
    its own is an error at import, never a quiet share of somebody else's cluster.
    """
    urls = [u.strip() for u in os.environ.get("OAF_TEST_DATABASE_URLS", "").split(",") if u.strip()]
    if not urls:
        single = os.environ.get("OAF_TEST_DATABASE_URL", "")
        workers = int(os.environ.get("PYTEST_XDIST_WORKER_COUNT", "1") or "1")
        if single and os.environ.get("PYTEST_XDIST_WORKER") and workers > 1:
            # Every worker would take this one URL: the shared-cluster run this function exists to
            # prevent. A single process (no -n, or -n 1) keeps working with it.
            raise RuntimeError(
                f"{workers} pytest workers and one OAF_TEST_DATABASE_URL would share a cluster; "
                f"name one per worker in OAF_TEST_DATABASE_URLS"
            )
        return single
    if len(set(urls)) != len(urls):
        raise RuntimeError("OAF_TEST_DATABASE_URLS names one cluster twice; each must be distinct")
    worker = os.environ.get("PYTEST_XDIST_WORKER", "")
    if not worker:
        return urls[0]
    index = int(worker.removeprefix("gw"))
    if index >= len(urls):
        raise RuntimeError(
            f"pytest worker {worker} has no cluster of its own: OAF_TEST_DATABASE_URLS names "
            f"{len(urls)}; run with -n {len(urls)} or fewer"
        )
    return urls[index]


ADMIN_URL = _admin_url()
TEMPLATE_DB = "t5_template"
ROSTER_NAMES = [r.name for r in ROLES]  # every phase: a later-phase role left over is removed too


def require_database() -> None:
    if not ADMIN_URL:
        if os.environ.get("CI"):
            pytest.fail("OAF_TEST_DATABASE_URL is not set (required under CI)")
        pytest.skip("OAF_TEST_DATABASE_URL is not set")


def plant_claimed_purge(conn: psycopg.Connection, tenant: uuid.UUID | str) -> None:
    """Put ``tenant`` where the grace-end purge leaves it after ``oaf.claim_grace_end_purge``.

    A deleted ``tenants`` row whose grace has ended and a claimed ``purge_schedule`` row: the
    state ``oaf.tenant_purge_claimed`` (README A27, ``m02_tenancy/0012_deletion_definers``)
    answers true for, so a module's purge is driven through M2's real claim check rather than a
    stand-in for it. Planted as the cluster administrator; an existing ``tenants`` row is moved
    to that state rather than duplicated.
    """
    conn.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind, state, deleted_at, purge_after) "
        "VALUES (%s, 'purged', 'standard', 'deleted', now() - interval '31 days', "
        "now() - interval '1 day') ON CONFLICT (id) DO UPDATE SET state = 'deleted', "
        "deleted_at = EXCLUDED.deleted_at, purge_after = EXCLUDED.purge_after",
        (tenant,),
    )
    conn.execute(
        "INSERT INTO m02_tenancy.purge_schedule (tenant_id, purge_after, claimed_at) "
        "VALUES (%s, now() - interval '1 day', now())",
        (tenant,),
    )


def url_for(user: str, password: str, database: str) -> str:
    base = make_url(ADMIN_URL)
    return base.set(username=user, password=password, database=database).render_as_string(
        hide_password=False
    )


def admin(database: str = "postgres") -> psycopg.Connection:
    return psycopg.connect(
        url_for(
            make_url(ADMIN_URL).username or "postgres", make_url(ADMIN_URL).password or "", database
        ),
        autocommit=True,
    )


def sa_engine(url: str) -> sa.Engine:
    parsed = make_url(url).set(drivername="postgresql+psycopg")
    return sa.create_engine(parsed, poolclass=NullPool)


def offer_vector_to_managed_admin() -> None:
    """The managed host's side of the ``vector`` extension, for a test whose admin is not a
    superuser (the ``doadmin`` shape): such a host offers pgvector to its admin (DigitalOcean's
    allowlist), which this cluster cannot, so the extension is put in ``template1`` and every new
    database has it already. ``drop_everything`` takes it out again (oaf-api#45)."""
    with admin("template1") as c:
        c.execute("CREATE EXTENSION IF NOT EXISTS vector SCHEMA public")


def drop_everything() -> None:
    """Every ``t5_*`` database, the roster and every ``t5_*`` role: the cluster as it started."""
    with admin("template1") as c:
        c.execute("DROP EXTENSION IF EXISTS vector")
    with admin() as c:
        for (name,) in c.execute(
            "SELECT datname FROM pg_database WHERE datname LIKE 't5\\_%'"
        ).fetchall():
            c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))
        extra = [
            r[0]
            for r in c.execute(
                "SELECT rolname FROM pg_roles WHERE rolname LIKE 't5\\_%'"
            ).fetchall()
        ]
        for name in [*ROSTER_NAMES, *extra]:
            c.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(name)))


def shipped_modules() -> list[str]:
    """The modules of ``MIGRATION_ORDER`` whose migration package this release ships, in order."""
    return [m for m in MIGRATION_ORDER if module_scripts(m) is not None]


def migrate_cli(database_url: str) -> subprocess.CompletedProcess[str]:
    """The real migrate step: the ``oaf-migrate`` script for every shipped module, in order, its
    hooks found by entry point. Returns the first failing run, or the last one."""
    script = Path(sys.executable).parent / "oaf-migrate"
    result: subprocess.CompletedProcess[str] | None = None
    for module in shipped_modules():
        result = subprocess.run(
            [
                str(script),
                "upgrade",
                "--module",
                module,
                "--migrations",
                MIGRATION_PACKAGES[module],
                "--database-url",
                database_url,
                "--lock-wait",
                "30s",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            env={k: v for k, v in os.environ.items() if k != "OAF_DATABASE_URL"},
        )
        if result.returncode != 0:
            return result
    assert result is not None
    return result


#: The release generation every test database starts with as current, as ``migrate-api``'s
#: ``oaf-release-record`` leaves a real install (OpenAgenticFramework#34): publish reads it, so a
#: database without one answers ``platform.unavailable`` to every publish through ``create_app``.
TEST_GENERATION = "sha256:" + "7e" * 32


def record_test_generation(database: str) -> None:
    """``TEST_GENERATION`` as the current generation of ``database``, its engines the harness's
    descriptors. A test about recording or reading generations clears it first
    (``clear_release_generations``)."""
    from tests.m06.harness import MINIMAL, MINIMAL_GIT, MINIMAL_MEMORY

    engines = {
        "engines": [d.model_dump(mode="json") for d in (MINIMAL, MINIMAL_GIT, MINIMAL_MEMORY)]
    }
    with admin(database) as c:
        c.execute(
            "INSERT INTO m05_tools.installation_release_generations VALUES "
            "(%s, %s::jsonb, '[]'::jsonb, now(), true)",
            (TEST_GENERATION, json.dumps(engines)),
        )


def clear_release_generations(database: str) -> None:
    """No generation at all, as on an install before its first ``oaf-release-record``."""
    with admin(database) as c:
        c.execute("DELETE FROM m05_tools.installation_release_generations")


class Install:
    """The roster on the test cluster and a migrated template database."""

    def __init__(self, secrets_root: Path) -> None:
        self.secrets_root = secrets_root
        self.built = False
        self.passwords: dict[str, str] = {}
        self.secrets_dir = secrets_root / "secrets"
        self.operator_output = ""

    def ensure(self) -> None:
        if self.built:
            return
        drop_everything()
        self.secrets_dir = self.secrets_root / f"secrets-{uuid.uuid4().hex[:8]}"
        out = io.StringIO()
        bootstrap(ADMIN_URL, self.secrets_dir, database=TEMPLATE_DB, operator_out=out)
        self.operator_output = out.getvalue()
        self.passwords = {
            p.name: (self.secrets_dir / f"{p.name}.password").read_text()
            for p in roster()
            if p.password_file
        }
        write_admission_password(self.passwords["oaf_admission"])
        result = migrate_cli(self.url("oaf_owner", TEMPLATE_DB))
        if result.returncode != 0:
            raise RuntimeError(f"migrating the template failed:\n{result.stderr}")
        record_test_generation(TEMPLATE_DB)
        self.built = True

    def teardown(self) -> None:
        drop_everything()
        self.built = False

    def url(self, role: str, database: str) -> str:
        return url_for(role, self.passwords[role], database)

    def fresh_database(self) -> str:
        self.ensure()
        name = f"t5_{uuid.uuid4().hex[:12]}"
        with admin() as c:
            c.execute(
                sql.SQL("CREATE DATABASE {} TEMPLATE {} OWNER oaf_maint").format(
                    sql.Identifier(name), sql.Identifier(TEMPLATE_DB)
                )
            )
        with admin(name) as c:
            apply_database_grants(c, name, roster())
        return name


def claim_cluster(basetemp: Path) -> None:
    """Refuse a cluster another worker of this run already holds.

    Distinct URL strings can still reach one cluster (``localhost`` and ``127.0.0.1``), which
    ``_admin_url`` cannot see. The ``system_identifier`` is fixed at initdb, so each worker
    claims it with an exclusive create in the directory every worker of one run shares (the parent
    of ``popen-gwK``). A serial run claims in its own directory and never collides.
    """
    with admin() as c:
        row = c.execute("SELECT system_identifier FROM pg_control_system()").fetchone()
    assert row is not None
    shared = basetemp.parent if os.environ.get("PYTEST_XDIST_WORKER") else basetemp
    claim = shared / f"oaf-cluster-{row[0]}"
    try:
        fd = os.open(claim, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        holder = claim.read_text().strip() or "another worker"
        raise RuntimeError(
            f"this cluster is already held by {holder} of this run: two entries of "
            f"OAF_TEST_DATABASE_URLS reach the same Postgres"
        ) from None
    with os.fdopen(fd, "w") as fh:
        fh.write(os.environ.get("PYTEST_XDIST_WORKER", "main"))


@pytest.fixture(scope="session")
def install(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Install]:
    require_database()
    claim_cluster(tmp_path_factory.getbasetemp())
    inst = Install(tmp_path_factory.mktemp("install"))
    yield inst
    inst.teardown()


@pytest.fixture
def fresh_db(install: Install) -> Iterator[str]:
    """A migrated database of its own, dropped afterwards."""
    name = install.fresh_database()
    yield name
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))


@pytest.fixture
def owner_conn(install: Install, fresh_db: str) -> Iterator[Connection]:
    """A connection to ``fresh_db`` as ``oaf_owner``: the identity the migrate step's guard has."""
    engine = sa_engine(install.url("oaf_owner", fresh_db))
    with engine.connect() as conn:
        yield conn
        conn.rollback()
    engine.dispose()


@pytest.fixture
def superuser(fresh_db: str) -> Iterator[psycopg.Connection]:
    """The cluster administrator on ``fresh_db``, for planting what a control needs."""
    with admin(fresh_db) as c:
        yield c
