# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The half of ``oaf-admin upgrade-check`` that runs **inside the new release's image**.

``upgrade-check`` (``upgrade.py``) runs on the host as the operator. What it is checking, though, is
the **new** release's migrations, and those exist only in the new release's image -- the host's own
``oaf-admin`` carries the current release's. So the host starts a throwaway container of the target
image and runs ``python -m oaf_api.m17_setup.commands.dryrun_migrate`` in it, pointed at the scratch
database. This module is that program. It is the same migrate step the install runs (``oaf-migrate
upgrade`` per shipped module, in ``MIGRATION_ORDER``, the guard after each pass), followed by the
guard over the whole database and ``check_module_edges`` (ADR 0010 point 8).

**It logs in as ``oaf_owner``, the migrate step's own login**, from the password file the install's
migrate step already reads (mounted into this container by subpath, one file). Not ``oaf_maint``:
objects a migration creates are owned by the role that runs it, so a dry run under any other login
would build a database whose ownership the guard rejects -- a dry run that fails for a reason the
real upgrade would not have. And not by environment variable or argument: both are in the daemon's
record of the container, which is the route ADR 0010 point 7a closes.

**It refuses any database whose name is not ``oaf_dryrun_*``.** This program migrates for real; the
one database it must never be pointed at is the live one, and a name check here is the last thing
between a mistyped flag and an unrehearsed upgrade of production.

**It also reports what this release provides** (``release``): the node kinds, built-in tools,
engines, expression language versions and workflow box image versions of the **target**. Those live
only in the target image, which is why the host cannot read them itself -- it asks each module
whether a published definition would still run on the target (``M08.check_upgrade_compatibility``),
and this is where the question's other half comes from. A report without it is read as "the target
release does not say", and nothing is reported for any published definition rather than everything.

**Output** is one line on stdout, ``OAF-DRYRUN-REPORT <json>``, and the exit status is 0 whenever
that line was written -- a failed migration is a *finding*, carried in the report, not a crash.
A missing line is how the host tells "the check could not run" from "the check ran and found
something", and it treats the first as a failure too: never as a pass.

Nothing in the report carries the password: every captured text is scrubbed of it before it leaves
this process, because the host writes the report to ``maintenance_records`` and the API serves that
table to the operator.
"""

from __future__ import annotations

import importlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

REPORT_MARKER = "OAF-DRYRUN-REPORT "
DRYRUN_PREFIX = "oaf_dryrun_"
OWNER = "oaf_owner"
DATABASE_ENV = "OAF_DRYRUN_DATABASE"
HOST_ENV = "OAF_DATABASE_HOST"
PORT_ENV = "OAF_DATABASE_PORT"
PASSWORD_FILE_ENV = "OAF_OWNER_PASSWORD_FILE"
DEFAULT_PASSWORD_FILE = "/run/oaf/secrets/oaf_owner.password"
#: How much of a failing step's stderr the report keeps. Enough to name the revision and the
#: statement; not a log.
STDERR_KEEP = 4000


class DryRunRefused(Exception):
    """The program cannot run at all. The host reads a missing report as a failure."""


def secret_forms(secret: str) -> list[str]:
    """Every spelling of ``secret`` a driver or a URL could print: as is, percent-encoded both
    ways (with and without ``/`` kept), and pgpass-escaped. Longest first, so a longer spelling is
    replaced before a shorter one inside it."""
    from urllib.parse import quote, quote_plus

    forms = {
        secret,
        quote(secret),
        quote(secret, safe=""),
        quote_plus(secret),
        quote_plus(secret, safe=""),
        pgpass_escape(secret),
    }
    return sorted((f for f in forms if f), key=len, reverse=True)


def scrub(text: str, secret: str) -> str:
    """``text`` with every spelling of ``secret`` replaced, then cut to ``STDERR_KEEP``.

    A second line of defence. The first is that no URL this program builds carries the password
    at all -- it reaches libpq through a password file -- so a message quoting a URL quotes none.
    """
    if secret:
        for form in secret_forms(secret):
            text = text.replace(form, "***")
    return text[-STDERR_KEEP:]


def pgpass_escape(value: str) -> str:
    """A ``.pgpass`` field: backslash and colon escaped with a backslash (libpq's own rule)."""
    return value.replace("\\", "\\\\").replace(":", "\\:")


def write_pgpass(directory: Path, password: str) -> Path:
    """A libpq password file for ``oaf_owner``, mode 0600, created exclusively in ``directory``.

    The password goes to libpq this way and in no URL, so neither this process nor any
    ``oaf-migrate`` child ever holds a connection string with the password in it -- and nothing
    that quotes one can print it.
    """
    path = directory / "pgpass"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(f"*:*:*:{OWNER}:{pgpass_escape(password)}\n")
    return path


def _target() -> tuple[str, str, str, str]:
    database = os.environ.get(DATABASE_ENV, "")
    if not database.startswith(DRYRUN_PREFIX) or len(database) <= len(DRYRUN_PREFIX):
        raise DryRunRefused(
            f"{DATABASE_ENV}={database!r} is not an {DRYRUN_PREFIX}* database; this program "
            f"migrates for real and refuses any other target"
        )
    host = os.environ.get(HOST_ENV, "postgres")
    port = os.environ.get(PORT_ENV, "5432")
    path = Path(os.environ.get(PASSWORD_FILE_ENV, DEFAULT_PASSWORD_FILE))
    try:
        password = path.read_text().strip()
    except OSError as exc:
        raise DryRunRefused(
            f"{path}: cannot read the migrate login's password ({exc.strerror})"
        ) from None
    if not password:
        raise DryRunRefused(f"{path} is empty")
    return database, host, port, password


def _url(database: str, host: str, port: str) -> str:
    """The scratch database's URL, **without a password**: libpq takes it from ``PGPASSFILE``."""
    from sqlalchemy.engine import URL

    return URL.create(
        "postgresql+psycopg",
        username=OWNER,
        host=host,
        port=int(port),
        database=database,
    ).render_as_string(hide_password=False)


def _current_revisions(engine: Any, module: str) -> list[str]:
    from sqlalchemy import text

    with engine.connect() as conn:
        exists = conn.execute(
            text("SELECT to_regclass(:t) IS NOT NULL"), {"t": f'"{module}".alembic_version'}
        ).scalar_one()
        if not exists:
            return []
        rows = conn.execute(text(f'SELECT version_num FROM "{module}".alembic_version'))
        return sorted(str(r[0]) for r in rows)


def _heads(package: str) -> set[str]:
    from alembic.script import ScriptDirectory

    location = Path(next(iter(importlib.import_module(package).__path__)))
    return set(ScriptDirectory(str(location)).get_heads())


def offline_sql(module: str, package: str, current: Sequence[str]) -> str:
    """Alembic's offline SQL from ``current`` to the heads of ``package`` (ADR 0010 point 8).

    Rendered, not executed: this is what the operator reads before choosing to upgrade. A revision
    that needs a live connection cannot render offline; the caller records that rather than failing
    the check over a document.
    """
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    from alembic.script import ScriptDirectory

    location = Path(next(iter(importlib.import_module(package).__path__)))
    script = ScriptDirectory(str(location))
    start = tuple(current)
    buf = io.StringIO()
    context = MigrationContext.configure(
        dialect_name="postgresql",
        opts={
            "as_sql": True,
            "output_buffer": buf,
            "script": script,
            "starting_rev": list(start) or None,
            "fn": lambda _rev, _ctx: script._upgrade_revs("heads", start),  # type: ignore[arg-type]
            "version_table": "alembic_version",
            "version_table_schema": module,
            "transaction_per_migration": True,
        },
    )
    with Operations.context(context):
        context.run_migrations()
    return buf.getvalue()


def target_version() -> str:
    """The release this image is, for the report. ``"target"`` when the package cannot say."""
    from importlib.metadata import PackageNotFoundError
    from importlib.metadata import version as package_version

    try:
        return package_version("oaf-api")
    except PackageNotFoundError:
        return "target"


def _platform_release() -> dict[str, Any]:
    """This release's description as JSON (``compatibility.describe_release``); raises when it
    cannot be built, which ``_run`` records as ``release: None`` with the exception's type.

    Imported here rather than at the top: this program's migrate step must not need the API's
    settings or M05's descriptors to run. And a release whose description cannot be built is
    "this release does not say", which the host reports as published definitions left
    unchecked -- never a dry run that failed over a document.
    """
    from oaf_api.m17_setup.commands.compatibility import describe_release

    return describe_release()


def run() -> dict[str, Any]:
    """Migrate the scratch database as the install's migrate step would; return the report."""
    database, host, port, password = _target()
    url = _url(database, host, port)
    workdir = Path(tempfile.mkdtemp(prefix="oaf-dryrun-"))
    pgpass = write_pgpass(workdir, password)
    # libpq reads it for this process's own connections too; every other PG* is dropped so an
    # inherited variable cannot redirect or re-credential them.
    for key in [k for k in os.environ if k.startswith("PG")]:
        del os.environ[key]
    os.environ["PGPASSFILE"] = str(pgpass)
    try:
        return _run(database, url, password)
    finally:
        pgpass.unlink(missing_ok=True)
        workdir.rmdir()


def _run(database: str, url: str, password: str) -> dict[str, Any]:
    import sqlalchemy as sa
    from sqlalchemy.pool import NullPool

    from oaf_api.db.guard.check import check
    from oaf_api.db.guard.coverage import shipped_modules, static_findings
    from oaf_api.db.guard.manifest import CURRENT_PHASE, MANIFEST
    from oaf_api.db.migrations import MIGRATION_PACKAGES
    from oaf_api.db.module_edges import check_module_edges

    report: dict[str, Any] = {
        "database": database,
        "modules": [],
        "failure": None,
        "guard_findings": [],
        "module_edge_findings": [],
        "offline_sql": "",
        "offline_sql_unavailable": [],
        "guard_ran": False,
    }
    # This release's own description, read from its code: what the host checks every published
    # workflow and agent against. Filled before anything that can fail, so a report that names a
    # failure still says which release the failure was against. Not knowing it is reported as
    # ``None``, never as a release that provides nothing.
    try:
        report["release"] = _platform_release()
    except Exception as exc:  # noqa: BLE001 - a document, never the reason a dry run fails
        report["release"] = None
        report["release_unavailable"] = scrub(type(exc).__name__, password)
    static = static_findings()
    if static:
        # The same refusal the install's migrate step makes before running anything.
        report["failure"] = {"step": "static", "detail": scrub("; ".join(static), password)}
        return report

    engine = sa.create_engine(url, poolclass=NullPool)
    try:
        sql_parts: list[str] = []
        migrate = Path(sys.executable).parent / "oaf-migrate"
        # The credential reaches each child as its environment, never its argv: the install's own
        # migrate step does the same with OAF_DATABASE_URL.
        child_env = dict(os.environ)  # PGPASSFILE, and no other PG*
        child_env["OAF_DATABASE_URL"] = url  # carries no password
        for module in shipped_modules():
            package = MIGRATION_PACKAGES[module]
            current = _current_revisions(engine, module)
            try:
                sql_parts.append(f"-- {module}: from {current or 'base'} to heads\n")
                sql_parts.append(offline_sql(module, package, current))
            except Exception as exc:
                report["offline_sql_unavailable"].append(
                    {"module": module, "reason": type(exc).__name__}
                )
            started = time.monotonic()
            done = subprocess.run(  # noqa: S603 - a fixed program, the credential in env only
                [str(migrate), "upgrade", "--module", module, "--migrations", package],
                capture_output=True,
                text=True,
                env=child_env,
                check=False,
            )
            seconds = round(time.monotonic() - started, 3)
            report["modules"].append(
                {"module": module, "seconds": seconds, "ok": done.returncode == 0}
            )
            if done.returncode != 0:
                # Stop at the first failure: the real migrate step does, and every later module
                # would be measured against a database the upgrade would never have produced.
                #
                # **Which step failed is read from the database, not from the message.** The
                # guard runs inside `oaf-migrate`, after a module's revisions have committed, and
                # its failure exits the same way a failed statement does. A module that reached
                # its heads applied every statement, so what failed after that was the guard.
                at_heads = set(_current_revisions(engine, module)) == _heads(package)
                report["failure"] = {
                    "step": "guard" if at_heads else "migrate",
                    "module": module,
                    "exit": done.returncode,
                    "detail": scrub(done.stderr, password),
                }
                break
        report["offline_sql"] = "".join(sql_parts)

        started = time.monotonic()
        with engine.connect() as conn:
            report["guard_findings"] = [
                scrub(f, password) for f in check(conn, MANIFEST, phase=CURRENT_PHASE)
            ]
            conn.rollback()
            report["module_edge_findings"] = [scrub(f, password) for f in check_module_edges(conn)]
            conn.rollback()
        # Stated, not inferred from empty lists: the host refuses a report without it, so a run
        # whose checks never executed cannot read as one whose checks found nothing.
        report["guard_ran"] = True
        report["checks_seconds"] = round(time.monotonic() - started, 3)
    except Exception as exc:
        if report["failure"] is None:
            report["failure"] = {
                "step": "checks",
                "detail": scrub(f"{type(exc).__name__}: {exc}", password),
            }
    finally:
        engine.dispose()
    return report


def main(argv: Sequence[str] | None = None) -> int:
    try:
        report = run()
    except DryRunRefused as refused:
        print(f"dryrun-migrate: {refused}", file=sys.stderr)
        return 2
    print(REPORT_MARKER + json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover - run as `python -m` in the target image
    raise SystemExit(main())
