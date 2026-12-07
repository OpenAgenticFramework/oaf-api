# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Fail-closed coverage for the ``guard`` CI job: nothing is migrated, or checked, by a hand list.

The guard inspects whatever database it is given, so a module whose migrations were never run
leaves tables that are simply absent, and pins that read as "not yet migrated". That passes. This
module closes the gap from both ends:

* ``static_findings`` finds every migration chain on disk and every module the manifest pins
  anything under, and refuses any that ``MIGRATION_ORDER`` / ``MIGRATION_PACKAGES`` does not name;
* ``database_findings`` refuses a database in which any shipped module is not at its head;
* ``main migrate`` is the one command the job runs: static check, then ``oaf-migrate upgrade`` for
  each shipped module of ``MIGRATION_ORDER`` (naming each in the log), then the database check.

Adding a module is one edit, to ``MIGRATION_ORDER`` and ``MIGRATION_PACKAGES``; leaving that edit
out is a red job, never a green one.
"""

import argparse
import os
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

import sqlalchemy as sa
from sqlalchemy import text
from sqlalchemy.engine import Connection, make_url

from oaf_api.db.guard.manifest import (
    CURRENT_PHASE,
    EXTERNAL_MODULES,
    MANIFEST,
    Manifest,
)
from oaf_api.db.guard.migration_text import module_scripts
from oaf_api.db.migrations import MIGRATION_ORDER, MIGRATION_PACKAGES

PACKAGE_ROOT = Path(__file__).resolve().parents[2]  # .../oaf_api


def discover_chains(root: Path = PACKAGE_ROOT) -> dict[str, Path]:
    """Every migration chain under ``root``: dotted package -> its directory.

    A chain is any directory named ``versions``, at any depth, whatever its parent is called and
    whatever it holds (an empty one counts: it is a module about to ship its first revision), and
    the package that holds it is the chain. Nothing is matched by module name or layout.
    """
    chains: dict[str, Path] = {}
    for versions in sorted(root.rglob("versions")):
        if not versions.is_dir():
            continue
        package = versions.parent
        chains[".".join((root.name, *package.relative_to(root).parts))] = package
    return chains


def _schema(name: str) -> str:
    return name.partition(".")[0]


def static_findings(
    manifest: Manifest = MANIFEST,
    *,
    root: Path = PACKAGE_ROOT,
    order: Sequence[str] = MIGRATION_ORDER,
    packages: dict[str, str] = MIGRATION_PACKAGES,
    phase: int = CURRENT_PHASE,
) -> list[str]:
    """Where the module list and what exists disagree; empty when every module is covered."""
    out: list[str] = []
    if set(order) != set(packages) or len(set(order)) != len(order):
        out.append("MIGRATION_ORDER and MIGRATION_PACKAGES name different modules (or repeat one)")
    named = set(packages.values())
    for dotted in sorted(discover_chains(root)):
        if dotted not in named:
            out.append(
                f"migration chain {dotted} is on disk but not in MIGRATION_PACKAGES "
                "(its tables would never be created or checked)"
            )
    # Everything the manifest pins for this phase (a later phase's definers name modules that do
    # not exist yet) must belong to a module the migrate step walks. Tables carry no phase: a
    # table pin is due the moment its module's migration lands.
    pinned: dict[str, str] = {}
    for table, pin in manifest.tables.items():
        pinned.setdefault(_schema(table), f"table {table}")
        if pin.migration is not None:
            pinned.setdefault(pin.migration.partition("/")[0], f"table {table}")
    for definer in (d for d in manifest.definers if d.phase <= phase):
        pinned.setdefault(_schema(definer.signature), f"definer {definer.signature}")
        if definer.migration:
            pinned.setdefault(definer.migration.partition("/")[0], f"definer {definer.signature}")
    for module, what in sorted(pinned.items()):
        if module in EXTERNAL_MODULES:
            # Another repository's chain, with its own oaf-migrate run after ours (ADR 0010). This
            # step never walks it -- that is what EXTERNAL_MODULES means -- so "not in
            # MIGRATION_ORDER" is the expected state for it and not a gap. Its pins are still
            # checked against the live catalogue by ``check``, and ``_delivery`` reads the
            # revisions their own version table records.
            continue
        if module not in packages:
            out.append(f"module {module}: pinned by {what} but not in MIGRATION_ORDER")
    return out


def shipped_modules(order: Sequence[str] = MIGRATION_ORDER) -> list[str]:
    """The modules of ``order`` whose migration package this release ships, in order."""
    return [m for m in order if module_scripts(m) is not None]


def database_findings(conn: Connection, order: Sequence[str] = MIGRATION_ORDER) -> list[str]:
    """Every shipped module that is not at its head in this database."""
    out: list[str] = []
    for module in shipped_modules(order):
        scripts = module_scripts(module)
        assert scripts is not None
        parents = {p for _, ps in scripts.revisions.values() for p in ps}
        heads = {r for r in scripts.revisions if r not in parents}
        table = conn.execute(
            text("SELECT to_regclass(:t)::text"), {"t": f"{module}.alembic_version"}
        ).scalar_one()
        applied = (
            set()
            if table is None
            else {r[0] for r in conn.execute(text(f"SELECT version_num FROM {table}")).all()}
        )
        if applied != heads:
            out.append(
                f"module {module}: at {sorted(applied)}, shipped head {sorted(heads)} "
                "(never migrated in this database)"
            )
    return out


def _migrate_script() -> str:
    beside = Path(sys.executable).parent / "oaf-migrate"
    found = str(beside) if beside.exists() else shutil.which("oaf-migrate")
    if found is None:
        raise SystemExit("oaf-migrate is not installed")
    return found


def migrate_all(database_url: str, *, lock_wait: str = "60s") -> int:
    """Static check, ``oaf-migrate upgrade`` per shipped module, database check. 0 when clean."""
    findings = static_findings()
    if findings:
        print("guard coverage: modules not covered:\n  " + "\n  ".join(findings), file=sys.stderr)
        return 1
    modules = shipped_modules()
    print(f"guard coverage: migrating {len(modules)} modules: {', '.join(modules)}", flush=True)
    for module in modules:
        print(f"guard coverage: upgrading {module} ({MIGRATION_PACKAGES[module]})", flush=True)
        run = subprocess.run(
            [
                _migrate_script(),
                "upgrade",
                "--module",
                module,
                "--migrations",
                MIGRATION_PACKAGES[module],
                "--database-url",
                database_url,
                "--lock-wait",
                lock_wait,
            ],
            env={k: v for k, v in os.environ.items() if k != "OAF_DATABASE_URL"},
        )
        if run.returncode != 0:
            print(f"guard coverage: upgrade of {module} failed", file=sys.stderr)
            return run.returncode
    engine = sa.create_engine(make_url(database_url).set(drivername="postgresql+psycopg"))
    try:
        with engine.connect() as conn:
            missing = database_findings(conn)
    finally:
        engine.dispose()
    if missing:
        print("guard coverage: not migrated:\n  " + "\n  ".join(missing), file=sys.stderr)
        return 1
    print(f"guard coverage: {len(modules)} modules migrated and at head", flush=True)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m oaf_api.db.guard.coverage")
    sub = parser.add_subparsers(dest="command", required=True)
    mig = sub.add_parser("migrate", help="migrate every shipped module, then verify coverage")
    mig.add_argument("--database-url", required=True)
    sub.add_parser("static", help="check the module list against the tree and the manifest only")
    args = parser.parse_args(argv)
    if args.command == "static":
        findings = static_findings()
        for f in findings:
            print(f, file=sys.stderr)
        return 1 if findings else 0
    return migrate_all(args.database_url)


if __name__ == "__main__":
    raise SystemExit(main())
