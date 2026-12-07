# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin restore`` goes onto a database-only install and refuses anything else (oaf-api#134).

The procedure ruled on oaf-api#134: start the database, its secrets and bootstrap -- no migrate
step -- run ``restore``, then start the install as usual. These drive the command's own check
against a real database; the whole round trip is the install test
``test_restore_onto_fresh_install_brings_back_rows_files_and_secrets``.

Both directions, so neither passes alone: a migrated database is refused before ``pg_restore`` is
reached and before anything is written, and a database-only one gets past the check.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import psycopg
import pytest
from psycopg import sql
from pydantic import SecretStr

from oaf_api.db.bootstrap import apply_database_grants, roster
from oaf_api.db.guard.manifest import MAINT
from oaf_api.m17_setup.commands import restore as restore_mod
from oaf_api.m17_setup.commands.backup import (
    BACKUP_FORMAT,
    DUMP_NAME,
    KEYS_DIR,
    MANIFEST_NAME,
    OBJECTS_DIR,
)
from oaf_api.m17_setup.commands.restore import DATABASE_ONLY, RestoreError, restore
from oaf_api.m18_files.backup import INDEX_NAME
from tests.dbsupport import Install, admin, url_for


class Reached(Exception):
    """Raised by the planted ``_pg_restore``: the command got past its target check."""


def _maint(install: Install, database: str) -> str:
    install.ensure()
    password = [line for line in install.operator_output.splitlines() if line.strip()][-1].strip()
    return url_for(MAINT, password, database)


def _set(tmp_path: Path) -> Path:
    out = tmp_path / "set"
    (out / KEYS_DIR).mkdir(parents=True)
    (out / OBJECTS_DIR).mkdir()
    (out / OBJECTS_DIR / INDEX_NAME).write_text("[]\n")
    (out / DUMP_NAME).write_bytes(b"PGDMP not reached")
    (out / MANIFEST_NAME).write_text(
        json.dumps(
            {
                "format": BACKUP_FORMAT,
                "postgres": DUMP_NAME,
                "sealed_key_count": 0,
                "objects": OBJECTS_DIR,
                "object_count": 0,
            }
        )
    )
    return out


class _Store:
    """M18's side of the target check: how many objects the store already holds; and its undo,
    which can be told to fail."""

    def __init__(self, held: int = 0, undo: str = "ok") -> None:
        self.held = held
        self.undo = undo
        self.undone = 0

    async def store_object_count(self) -> int:
        return self.held

    async def undo_restored(self, restored: object) -> int:
        self.undone += 1
        if self.undo == "raises":
            raise OSError("the disk went away")
        return 2 if self.undo == "leftovers" else 0


@pytest.fixture
def database_only(install: Install) -> Iterator[str]:
    """A database as bootstrap leaves it: owned by ``oaf_maint``, its grants, and no schema."""
    install.ensure()
    name = f"t134_{uuid.uuid4().hex[:10]}"
    with admin() as c:
        c.execute(
            sql.SQL("CREATE DATABASE {} OWNER {}").format(
                sql.Identifier(name), sql.Identifier(MAINT)
            )
        )
    with admin(name) as c:
        apply_database_grants(c, name, roster())
    yield name
    with admin() as c:
        c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))


def _plant(monkeypatch: pytest.MonkeyPatch) -> None:
    async def reached(conninfo: str, dump: Path) -> None:
        raise Reached

    monkeypatch.setattr(restore_mod, "_pg_restore", reached)


def _restore(src: Path, conninfo: str, store: _Store | None = None) -> None:
    asyncio.run(
        restore(
            src=src,
            conninfo=conninfo,
            passphrase=SecretStr("x"),
            vault=cast(Any, object()),
            files=cast(Any, store or _Store()),
            services=None,
            compose_files=(),
        )
    )


def test_restore_refuses_a_database_that_already_has_module_schemas(
    install: Install, fresh_db: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A migrated install -- what ``docker compose up`` leaves -- is refused, the refusal names
    the procedure, and nothing is written: ``pg_restore`` never runs and no record is opened."""
    _plant(monkeypatch)
    with admin(fresh_db) as c:
        (before,) = c.execute("SELECT count(*) FROM m17_setup.maintenance_records").fetchone() or (
            None,
        )

    with pytest.raises(RestoreError) as refused:
        _restore(_set(tmp_path), _maint(install, fresh_db))

    assert DATABASE_ONLY in str(refused.value)
    assert "m01_identity" in str(refused.value)
    with admin(fresh_db) as c:
        assert c.execute("SELECT count(*) FROM m17_setup.maintenance_records").fetchone() == (
            before,
        )


def test_restore_accepts_a_database_only_install(
    install: Install, database_only: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: the database bootstrap leaves passes the check and reaches ``pg_restore``.
    Without it, a check that refused every database would pass the test above."""
    _plant(monkeypatch)
    with pytest.raises(Reached):
        _restore(_set(tmp_path), _maint(install, database_only))


def test_restore_refuses_an_object_store_that_already_holds_objects(
    install: Install, database_only: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A database-only install whose object store is not empty is refused too, before anything
    is written: restored objects land at the keys the restored rows build, and one already there
    is not this set's (oaf-api#34). ``test_restore_accepts_a_database_only_install`` is the
    control: the same target with an empty store reaches ``pg_restore``."""
    _plant(monkeypatch)
    with pytest.raises(RestoreError, match="object store already holds 3 object"):
        _restore(_set(tmp_path), _maint(install, database_only), _Store(held=3))
    assert restore_mod._module_schemas(_maint(install, database_only)) == []


def test_the_check_is_read_as_oaf_maint_and_names_no_credential(
    install: Install, database_only: str
) -> None:
    """The check connects with the operator's login, and a failure to connect says so without
    quoting the connection string it was given."""
    good = _maint(install, database_only)
    assert restore_mod._module_schemas(good) == []
    bad = good.replace(f"{MAINT}:", f"{MAINT}:not-the-password-", 1)
    assert bad != good
    with pytest.raises(RestoreError) as failed:
        restore_mod._module_schemas(bad)
    assert "not-the-password" not in str(failed.value)
    assert failed.value.__cause__ is None and failed.value.__suppress_context__
    with psycopg.connect(good) as conn:
        assert conn.execute("SELECT current_user").fetchone() == (MAINT,)


# --- review round 1: one critical section, and nothing partial after a failure -----------------


def _restore_async(
    src: Path, conninfo: str, keys_dir: Path | None = None, store: _Store | None = None
) -> Any:
    return restore(
        src=src,
        conninfo=conninfo,
        passphrase=SecretStr("x"),
        vault=cast(Any, object()),
        files=cast(Any, store or _Store()),
        services=None,
        compose_files=(),
        keys_dir=keys_dir,
    )


def test_two_concurrent_restores_the_second_refuses(
    install: Install, database_only: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The emptiness check and the restore are one critical section: while one restore is inside
    ``pg_restore``, a second against the same database refuses before writing anything, naming
    the lock. Then the first finishes as it would have alone."""
    conninfo = _maint(install, database_only)
    src = _set(tmp_path)

    async def scenario() -> None:
        entered, release = asyncio.Event(), asyncio.Event()

        async def slow(conninfo: str, dump: Path) -> None:
            entered.set()
            await release.wait()
            raise Reached

        monkeypatch.setattr(restore_mod, "_pg_restore", slow)
        first = asyncio.create_task(_restore_async(src, conninfo))
        await asyncio.wait_for(entered.wait(), 60)
        # Bounded: without the lock the second restore would reach the planted `pg_restore`
        # and wait there for ever, which must read as a failure and not as a hang.
        with pytest.raises(RestoreError, match="oaf-admin:restore' is held"):
            await asyncio.wait_for(_restore_async(src, conninfo), 60)
        release.set()
        with pytest.raises(Reached):
            await first

    asyncio.run(scenario())


def test_a_running_migrate_step_makes_restore_refuse(
    install: Install, database_only: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``oaf-migrate upgrade`` holds ``oaf-migrate:<module>`` for its whole run (oaf-kernel's
    migrate lock). A restore that meets it held refuses rather than restoring underneath it."""
    _plant(monkeypatch)
    src = _set(tmp_path)
    with psycopg.connect(_maint(install, database_only), autocommit=True) as migrating:
        migrating.execute("SELECT pg_advisory_lock(hashtext('oaf-migrate:m03_vault'))")
        with pytest.raises(RestoreError, match="oaf-migrate:m03_vault' is held"):
            _restore(src, _maint(install, database_only))
    # The control: with the migration gone, the same restore gets past its locks.
    with pytest.raises(Reached):
        _restore(src, _maint(install, database_only))


def test_a_failure_after_the_restore_started_leaves_a_database_only_install(
    install: Install, database_only: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whatever fails once writing has begun, the target goes back to what it was: no module
    schema in the database and no key file the restore wrote. Planted: a ``pg_restore`` that
    creates a schema with a table in it and drops a key file, then fails."""
    conninfo = _maint(install, database_only)
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    (keys / "already-there").write_text("the operator's")

    class Failed(Exception):
        pass

    async def half(conninfo: str, dump: Path) -> None:
        with psycopg.connect(conninfo, autocommit=True) as conn:
            conn.execute("CREATE SCHEMA m01_identity AUTHORIZATION oaf_owner")
            conn.execute("CREATE TABLE m01_identity.half (id int)")
            conn.execute("CREATE TABLE public.half (id int)")
            conn.execute("GRANT USAGE ON SCHEMA public TO oaf_app")
        (keys / "mk-000000000001.key").write_bytes(b"\0" * 32)
        raise Failed

    monkeypatch.setattr(restore_mod, "_pg_restore", half)
    with pytest.raises(Failed):
        asyncio.run(_restore_async(_set(tmp_path), conninfo, keys))

    assert restore_mod._module_schemas(conninfo) == []
    assert restore_mod._not_database_only(conninfo) == [], "public was not put back"
    assert {p.name for p in keys.iterdir()} == {"already-there"}


@pytest.mark.parametrize("undo", ["raises", "leftovers"])
def test_an_object_undo_that_fails_still_undoes_the_database_and_keys_and_says_so(
    install: Install,
    database_only: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    undo: str,
) -> None:
    """Review round 1 on oaf-api#400: when taking the restored objects back out fails -- raising,
    or reporting objects it could not remove -- the database and the key files are still undone,
    and the refusal names the object failure. Before the fix the object failure raised first and
    left the restored schemas and master keys in place."""
    conninfo = _maint(install, database_only)
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)

    async def half(conninfo: str, dump: Path) -> None:
        with psycopg.connect(conninfo, autocommit=True) as conn:
            conn.execute("CREATE SCHEMA m01_identity AUTHORIZATION oaf_owner")
        (keys / "mk-000000000001.key").write_bytes(b"\0" * 32)
        raise RuntimeError("pg_restore failed")

    monkeypatch.setattr(restore_mod, "_pg_restore", half)
    store = _Store(undo=undo)
    with pytest.raises(RestoreError, match="could not be fully undone") as refused:
        asyncio.run(_restore_async(_set(tmp_path), conninfo, keys, store))
    assert "object" in str(refused.value)
    assert store.undone == 1
    assert restore_mod._module_schemas(conninfo) == [], "the database was left restored"
    assert list(keys.iterdir()) == [], "a restored master key was left behind"


@pytest.mark.parametrize(
    "plant",
    [
        "CREATE TABLE public.planted (id int)",
        "CREATE FUNCTION public.planted() RETURNS int LANGUAGE sql AS 'SELECT 1'",
        "CREATE TYPE public.planted AS ENUM ('x')",
        # oaf_app and oaf_owner hold USAGE from bootstrap (pgvector, oaf-api#45); the worker never.
        "GRANT USAGE ON SCHEMA public TO oaf_worker",
        # Only the ``vector`` extension's members are bootstrap's; another extension's are not
        # (oaf-api#45 review).
        "CREATE EXTENSION citext SCHEMA public",
        # A right bootstrap does grant, but WITH GRANT OPTION, is not bootstrap's either.
        "GRANT USAGE ON SCHEMA public TO oaf_app WITH GRANT OPTION",
    ],
    ids=["table", "function", "type", "acl", "other-extension", "grant-option"],
)
def test_restore_refuses_a_public_schema_that_is_not_as_bootstrap_left_it(
    install: Install,
    database_only: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    plant: str,
) -> None:
    """``public`` is part of "database-only": an object in it, or a right bootstrap does not
    grant on it, is refused like a module schema, before anything is written. The database-only
    control above is this test's other half: bootstrap's own ``public`` passes."""
    _plant(monkeypatch)
    with admin(database_only) as c:
        c.execute(plant)  # type: ignore[arg-type]
    with pytest.raises(RestoreError, match="not as bootstrap left it: public") as refused:
        _restore(_set(tmp_path), _maint(install, database_only))
    assert DATABASE_ONLY in str(refused.value)


def test_a_failed_momentary_grant_takes_the_earlier_ones_with_it(
    install: Install, database_only: str
) -> None:
    """The momentary ``CREATE`` grants run inside the restore's one transaction. Planted: the
    second grant names a role that does not exist, so it fails -- and the first, which
    succeeded, is gone with the rollback. The control: the same grants with a good second role,
    committed without the revoke, are there; with the revoke, none is."""
    conninfo = _maint(install, database_only)
    with psycopg.connect(conninfo, autocommit=True) as conn:
        conn.execute("CREATE SCHEMA t134_a AUTHORIZATION oaf_owner")
        conn.execute("CREATE SCHEMA t134_b AUTHORIZATION oaf_owner")

    def can_create(role: str, schema: str) -> bool:
        with psycopg.connect(conninfo) as conn:
            row = conn.execute(
                "SELECT has_schema_privilege(%s, %s, 'CREATE')", (role, schema)
            ).fetchone()
        return bool(row and row[0])

    grant, revoke = restore_mod.bracket_sql(
        [("t134_a", "oaf_minting"), ("t134_b", "t134_no_such_role")]
    )
    with psycopg.connect(conninfo) as conn:
        with pytest.raises(psycopg.errors.UndefinedObject):
            conn.execute(grant.encode())
        conn.rollback()
    assert not can_create("oaf_minting", "t134_a"), "the first grant outlived the failed second"

    grant, revoke = restore_mod.bracket_sql([("t134_a", "oaf_minting"), ("t134_b", "oaf_fleet")])
    with psycopg.connect(conninfo) as conn:
        conn.execute(grant.encode())
        conn.commit()
    assert can_create("oaf_minting", "t134_a") and can_create("oaf_fleet", "t134_b")
    with psycopg.connect(conninfo, autocommit=True) as conn:
        conn.execute("REVOKE CREATE ON SCHEMA t134_a FROM oaf_minting")
        conn.execute("REVOKE CREATE ON SCHEMA t134_b FROM oaf_fleet")
    with psycopg.connect(conninfo) as conn:
        conn.execute(grant.encode())
        conn.execute(revoke.encode())
        conn.commit()
    assert not can_create("oaf_minting", "t134_a") and not can_create("oaf_fleet", "t134_b")
