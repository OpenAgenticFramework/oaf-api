# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin restore``: a backup set back onto a fresh install (contract M17 section 2b).

The order is **Postgres, then the master keys, then the objects**, and it is forced rather than
chosen.
``M03.restore_from_backup`` proves a sealed backup holds the key it names by checking it against
the ``key_check`` recorded in ``master_keys`` when the key was created (ADR 0016 point 7) -- so the
database has to be there before a key can be validated at all. A restore that wrote keys first
would have nothing to check them against and would accept any correctly sealed bytes.

**What a dump does not carry, and why this command reapplies it.** ``pg_dump`` captures schemas,
rows and object ownership; it does not capture database-level state -- ``CONNECT`` grants, the
``PUBLIC`` revocations, ``ALTER DATABASE … SET`` and ``ALTER ROLE … IN DATABASE … SET``. A restore
that stopped at the dump would come up with ``PUBLIC`` still holding rights the install revokes at
bootstrap, which is a quieter failure than a missing table: everything works, and the database is
open in a way the guard exists to catch. It is reapplied with ``apply_database_grants`` -- the same
function bootstrap uses, not a second copy of the list, so the two cannot drift.

**Onto a database-only install, and nothing else** (ruled on oaf-api#134). The operator brings up
the database, its secrets and bootstrap -- no migrate step -- runs this command, then starts the
install as usual. A database that already holds a module schema is refused before anything is
written: ``pg_restore`` would stop at the first ``CREATE SCHEMA`` with half of nothing done, and a
restore that merged into a migrated install would be neither the backup nor the install.

**One transaction, in two parts, because an owner role needs ``CREATE`` on its schema for one
moment.** Postgres hands an object to a new owner only when that owner may create in the object's
schema, which is why every migration that gives a definer to its owner role grants that role
``CREATE`` and takes it back again. A dump carries the ``ALTER ... OWNER TO`` and not the momentary
grant, so a plain ``pg_restore`` as ``oaf_maint`` stops at the first definer. So ``pg_restore``
only renders the archive as SQL, and one ``psql`` session runs, between ``BEGIN`` and ``COMMIT``:
the schemas and their ACLs, a ``CREATE`` for each owner role on the schema it owns something in,
every other object, and the revoke of exactly those grants. Only roles the manifest pins as object
owners (``OBJECT_OWNER_ROLES``) are granted anything. ``oaf_maint`` can do all of it because
bootstrap makes it a member of every one of those roles (ADR 0010 point 7a). Everything commits or
nothing does: a failure stops ``psql`` before the commit, and every child of this command dies
with it (``PR_SET_PDEATHSIG``), so a killed restore leaves an open transaction that Postgres rolls
back -- within a second even if it was waiting on a lock (``client_connection_check_interval``).

**Then the objects** (P2-9c, oaf-api#34), through M18's ``restore_objects``: every object a restored
row references, taken from the set only at the key that row builds and written there behind the
adapter's wall bound to the row's own tenant -- so nothing in the set decides where anything lands,
and an object under one tenant's prefix can never be placed under another's. Each must match the
set's index and its row (M18's ``backup.py``). **A row whose object did not come back refuses
the restore**: a file that is listed and cannot be read is the gap 6.15 exists to catch, and it
would otherwise surface the first time somebody downloads it. The object store must be empty
before the restore starts, as the database must be database-only; a failure later takes back out
every object this restore created -- and only those, each only while it is still the file the
restore created. A restore never replaces an object: each is created at a name nothing holds
(``put_new``), so an object somebody else put there first is left alone and its row counts as not
restored. Two installs must not share one ``OAF_FILES_DIR``; this keeps a mistake there from
destroying the other install's objects, it does not make sharing safe.

**The restored service identities are forgotten, and this install's tokens registered**
(oaf-api#593).
The dump carries the old install's ``oaf.service_identities``: hashes of token files that live on
the old host's volumes and that a backup set never holds (they are secrets). On a database-only
install those identities can never authenticate, and first boot, setup being finished, may register
nothing in their place, so every service would refuse to start. So right after the dump is in, the
restore deletes every row of ``oaf.service_identities`` (as ``oaf_maint``, under M1's table lock)
and registers nothing there. Then, through the install's compose files, it runs the first-boot
service once (``--no-deps``): first boot writes this install's token files and, setup being
finished and no service holding an identity, answers ``pending_upgrade`` for each and registers
none -- ``oaf_firstboot`` gains nothing after setup. Last, the restore registers those tokens as
``oaf_maint`` with ``register_missing_tokens``, the step ``oaf-admin upgrade`` uses (oaf-api#439):
``oaf.upgrade_register_service`` registers a service only when it holds no identity at all. A token
the compose file declares and first boot did not write, or a service that already holds another
identity (``kept``), refuses the restore and undoes it.

**Then the guard runs, and a finding refuses the restore.** The point of 6.15 *restores are tested*
is that a restore nobody checked is a backup nobody has.

**Nothing partial on a bad passphrase.** Every sealed file is opened in memory **before Postgres is
touched** -- opening one is an authenticated decryption, so a wrong passphrase, or a file that is
not a sealed backup, is refused (``vault.backup_invalid``) with the database and the key directory
exactly as they were found. The check against each key's recorded ``key_check`` still happens
after the dump is in, because only the restored database holds it.

**Nothing partial on any later failure either.** Once the restore has started writing, any failure
-- ``pg_restore``, a key that fails its ``key_check``, a guard finding -- drops every schema the
restore created and removes every key file it wrote, so the target is a database-only install
again and the operator can simply run the command once more.

**One restore at a time, and no migration underneath it.** The emptiness check and the restore are
one critical section: before the check this command takes, on one session held until it returns,
its own advisory lock and the lock every ``oaf-migrate upgrade`` takes for each module
(``oaf-migrate:<module>``, oaf-kernel's migrate lock). Each is a *try*: if any is held, a second
restore or a migrate step is already running and this one refuses, having written nothing. A
migrate step that starts afterwards waits for the restore to finish and then finds every module at
its head.
"""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import json
import os
import re
import signal
import sys
import tempfile
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

import psycopg
from oaf_kernel.contracts.m18_files import BackupTarget, ObjectRestoreReport
from oaf_kernel.db import maintenance_transaction
from oaf_kernel.errors import ApiError
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict
from pydantic import SecretStr
from sqlalchemy import create_engine as sa_create_engine
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.sql.elements import TextClause

from oaf_api.db.bootstrap import EXTENSION_USERS, apply_database_grants, roster
from oaf_api.db.guard.check import check
from oaf_api.db.guard.manifest import (
    CURRENT_PHASE,
    EXTERNAL_MODULES,
    MANIFEST,
    OBJECT_OWNER_ROLES,
)
from oaf_api.db.login import login_engine
from oaf_api.db.migrations import MIGRATION_ORDER
from oaf_api.m03_vault.errors import vault_error
from oaf_api.m03_vault.lifecycle import BackupInvalid, MasterKeys, unseal_backup
from oaf_api.m17_setup.commands.backup import (
    BACKUP_FORMAT,
    DUMP_NAME,
    KEYS_DIR,
    MANIFEST_NAME,
    OBJECTS_DIR,
    pg_env,
    stderr_excerpt,
)
from oaf_api.m17_setup.commands.login_refused import LoginRefused, password_refused
from oaf_api.m17_setup.commands.maintenance import MaintenanceError, register_missing_tokens
from oaf_api.m18_files.backup import BackupObjectsInvalid, RestoredObjects, read_index

__all__ = [
    "RestoreError",
    "RestoreResult",
    "RestoreServices",
    "TocEntry",
    "parse_toc",
    "restore",
    "sealed_files",
    "split_toc",
]

#: The operator's procedure, named in the refusal so the message says what to do instead.
DATABASE_ONLY = (
    "restore goes onto a database-only install: start the database, its secrets and bootstrap "
    "only (no migrate step), run `oaf-admin restore`, then start the install as usual"
)

#: This command's own advisory lock; held with every module's migrate lock (see the docstring).
RESTORE_LOCK = "oaf-admin:restore"


def lock_keys() -> list[str]:
    """Every advisory lock a restore holds: its own, then each module's ``oaf-migrate`` lock."""
    modules = (*MIGRATION_ORDER, *sorted(EXTERNAL_MODULES))
    return [RESTORE_LOCK, *(f"oaf-migrate:{m}" for m in modules)]


#: One entry of ``pg_restore --list``:
#: ``<id>; <catalog oid> <oid> <DESC> <namespace> <tag> <owner>``.
#: ``DESC`` is one or more upper-case words (``TABLE DATA``, ``FK CONSTRAINT``); the namespace is
#: ``-`` for an object that lives in none. The owner is **empty** for an extension and its comment
#: (``2; 3079 16578 EXTENSION - vector `` with a trailing space, on every install: bootstrap
#: creates ``vector``), so it may be. pg_restore prints that trailing space only when the owner
#: is empty, so a named owner is never read as part of the tag.
_TOC_ENTRY = re.compile(r"^(\d+); (\d+) (\d+) ((?:[A-Z]+ )+)(\S+) (.*) (\S*)$")

_OPEN_RECORD = text(
    "INSERT INTO m17_setup.maintenance_records (id, kind, started_at)"
    " VALUES (:id, 'restore', :started_at)"
)
_CLOSE_RECORD = text(
    "UPDATE m17_setup.maintenance_records"
    " SET finished_at = :finished_at, result = :result, report = CAST(:report AS jsonb)"
    " WHERE id = :id"
)


#: The formats a set may be read in. Format 1 (before oaf-api#34) carries no object store: a
#: rollback, which swaps the database back and leaves the store alone, can still read one; a full
#: restore cannot, because it would bring back rows whose objects the set does not hold.
READABLE_FORMATS = frozenset({1, BACKUP_FORMAT})


class RestoreError(Exception):
    """The restore could not be completed. Carries no passphrase and no connection string."""


class RestoreObjects(Protocol):
    """M18's ``FilesMaintenance``, as much of it as a restore uses."""

    async def store_object_count(self) -> int: ...

    async def restore_objects(
        self, source: BackupTarget, *, restored: RestoredObjects | None = None
    ) -> ObjectRestoreReport: ...

    async def undo_restored(self, restored: RestoredObjects) -> int: ...


class RestoreServices(Protocol):
    """The install's compose services, as much of them as a restore uses (oaf-api#593)."""

    async def run_first_boot(self, files: Sequence[Path]) -> None:
        """Run the release's first-boot service once, with no dependency started."""
        ...

    async def expected_tokens(self, files: Sequence[Path]) -> set[str]: ...

    async def token_hashes(self, files: Sequence[Path]) -> dict[str, str]: ...


#: Every restored service identity, gone: the old install's token files are not on this install and
#: never come back with a set, so none of those rows can authenticate here (oaf-api#593). M1's lock
#: first, the one its writer takes, so nothing registers between the lock and the delete.
_FORGET_IDENTITIES = (
    "LOCK TABLE oaf.service_identities IN SHARE ROW EXCLUSIVE MODE",
    "DELETE FROM oaf.service_identities",
)


@dataclass(frozen=True)
class RestoreResult:
    record_id: uuid.UUID
    sealed_keys_restored: int
    guard_findings: tuple[str, ...]
    objects_restored: int = 0
    identities_forgotten: int = 0
    tokens_registered: tuple[str, ...] = ()


def sealed_files(src: Path) -> list[Path]:
    """The sealed master-key files of a set, in a fixed order, from a fixed directory.

    **Enumerated, never built from anything inside a file.** The names this command's own backup
    writes are indexes, and the key id that matters is validated by ``M03.restore_from_backup``
    when the bytes are read back (ADR 0016 point 7 -- a crafted backup must not reach a path).
    Sorting by name makes the order the one they were written in, so a failure names the same file
    on a second run.
    """
    keys_dir = src / KEYS_DIR
    if not keys_dir.is_dir():
        return []
    return sorted(p for p in keys_dir.glob("*.sealed") if p.is_file())


def read_manifest(src: Path) -> dict[str, object]:
    """The set's own description, or a refusal. A set with no manifest is not a set."""
    path = src / MANIFEST_NAME
    if not path.is_file():
        raise RestoreError(f"{src} holds no {MANIFEST_NAME}, so it is not a backup set")
    try:
        manifest = json.loads(path.read_text())
    except ValueError as bad:
        raise RestoreError(f"{MANIFEST_NAME} is not readable JSON: {bad}") from None
    if not isinstance(manifest, dict):
        raise RestoreError(f"{MANIFEST_NAME} is not an object")
    found = manifest.get("format")
    if found not in READABLE_FORMATS or isinstance(found, bool):
        # Refusing an unknown format rather than guessing: a later layout that moved the dump or
        # the key directory would otherwise be restored as an empty success.
        raise RestoreError(
            f"{MANIFEST_NAME} is format {found!r}; this build reads formats "
            f"{sorted(READABLE_FORMATS)}"
        )
    if not (src / DUMP_NAME).is_file():
        raise RestoreError(f"{src} holds no {DUMP_NAME}")
    if found == BACKUP_FORMAT:
        count = manifest.get("object_count")
        if manifest.get("objects") != OBJECTS_DIR or not isinstance(count, int) or count < 0:
            raise RestoreError(f"{MANIFEST_NAME} does not describe the set's objects")
    return manifest


def object_index_count(src: Path) -> int:
    """How many objects the set's own index lists; a refusal when it cannot be read."""
    try:
        return len(read_index(src / OBJECTS_DIR))
    except BackupObjectsInvalid as bad:
        raise RestoreError(f"{OBJECTS_DIR}/: {bad}") from None


@dataclass(frozen=True)
class TocEntry:
    """One parsed line of a dump's table of contents. ``line`` is kept verbatim for ``-L``."""

    line: str
    catalog: str
    desc: str
    namespace: str
    tag: str
    owner: str


def parse_toc(listing: str) -> list[TocEntry]:
    """Every entry of ``pg_restore --list``, in order. Comment lines are dropped.

    A line that names an entry but does not parse is refused rather than dropped: ``-L`` restores
    only what it lists, so a skipped line would be an object silently missing from the restore.
    """
    entries: list[TocEntry] = []
    for line in listing.splitlines():
        if not line.strip() or line.startswith(";"):
            continue
        found = _TOC_ENTRY.match(line)
        if found is None:
            raise RestoreError(
                f"the dump's table of contents has an entry this build cannot read: {line[:80]!r}"
            )
        _, catalog, _, desc, namespace, tag, owner = found.groups()
        entries.append(TocEntry(line, catalog, desc.strip(), namespace, tag, owner))
    return entries


def _schema_entry(entry: TocEntry) -> bool:
    return entry.desc == "SCHEMA" or (entry.desc == "ACL" and entry.tag.startswith("SCHEMA "))


def _extension_comment(entry: TocEntry) -> bool:
    """``COMMENT ON EXTENSION <name>``: left out of the restore (oaf-api#591).

    Only the extension's owner may comment on it, and that is the administrator, never
    ``oaf_maint``, so restoring it stops the restore. It carries nothing of the install's: the
    extension's own script sets it when bootstrap creates the extension, and the dump's
    ``CREATE EXTENSION IF NOT EXISTS`` leaves bootstrap's extension, comment included, as it is.
    """
    return entry.desc == "COMMENT" and entry.namespace == "-" and entry.tag.startswith("EXTENSION ")


def split_toc(
    entries: list[TocEntry],
) -> tuple[list[TocEntry], list[TocEntry], list[tuple[str, str]]]:
    """``(first pass, second pass, (schema, role) pairs needing a momentary CREATE)``.

    The first pass is the schemas and their ACLs; the second, everything else but an extension's
    comment (``_extension_comment``). A pair is a schema created by the first pass and
    a role of ``OBJECT_OWNER_ROLES`` that owns an object of the second pass in it without owning
    the schema. An owner outside that set is never granted anything: ``pg_restore`` then stops at
    its ``ALTER ... OWNER TO``, and the guard names the role, which is the right place to learn
    about an owner nobody pinned.
    """
    first = [e for e in entries if _schema_entry(e)]
    second = [e for e in entries if not _schema_entry(e) and not _extension_comment(e)]
    schema_owner = {e.tag: e.owner for e in first if e.desc == "SCHEMA"}
    pairs = sorted(
        {
            (e.namespace, e.owner)
            for e in second
            if e.catalog != "0"
            and e.namespace in schema_owner
            and e.owner != schema_owner[e.namespace]
            and e.owner in OBJECT_OWNER_ROLES
        }
    )
    return first, second, pairs


async def _record(engine: AsyncEngine, statement: TextClause, params: dict[str, object]) -> None:
    """One `maintenance_records` write, with the driver's exception not allowed out (see backup)."""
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
        raise RestoreError(f"a maintenance record could not be written (SQLSTATE {sqlstate})")


async def _pg_restore_run(env: dict[str, str], what: str, *argv: str) -> bytes:
    """One ``pg_restore`` that reads the archive and connects to nothing; its stdout."""
    process = await asyncio.create_subprocess_exec(
        "pg_restore",
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
        start_new_session=True,
        preexec_fn=_die_with_parent,
    )
    try:
        stdout, stderr = await process.communicate()
    finally:
        await _reap(process)
    if process.returncode != 0:
        raise RestoreError(
            f"pg_restore ({what}) exited {process.returncode}: "
            f"{stderr_excerpt(stderr, env.get('PGPASSWORD'))}"
        )
    return stdout


def _die_with_parent() -> None:  # pragma: no cover - runs in the child, between fork and exec
    """``PR_SET_PDEATHSIG``: the child is killed when this process dies, however it dies."""
    if sys.platform.startswith("linux"):
        ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL)


# Every child runs in its own session (``start_new_session``), so it can be killed as a group,
# and dies with this process (``preexec_fn=_die_with_parent``).


async def _reap(process: asyncio.subprocess.Process) -> None:
    """Kill ``process``'s whole group if it is still running, and wait for it."""
    if process.returncode is None:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
        await process.wait()


def bracket_sql(pairs: list[tuple[str, str]]) -> tuple[str, str]:
    """``(grant, revoke)``: the momentary ``CREATE`` of each ``(schema, role)`` pair, and taking
    back exactly the grants made.

    Both run inside the restore's one transaction. A grant is made only where the role lacks
    ``CREATE`` and is recorded in a temporary table that the commit drops, so the revoke never
    takes away a privilege the dump itself carried.
    """
    grant = [
        "CREATE TEMPORARY TABLE oaf_restore_granted (nsp text, rol text) ON COMMIT DROP;",
    ]
    for schema, role in pairs:
        s = sql.Literal(schema).as_string(None)
        r = sql.Literal(role).as_string(None)
        statement = sql.SQL("GRANT CREATE ON SCHEMA {} TO {}").format(
            sql.Identifier(schema), sql.Identifier(role)
        )
        grant.append(
            "DO $oaf$ BEGIN "
            f"IF NOT has_schema_privilege({r}, {s}, 'CREATE') THEN "
            f"EXECUTE {sql.Literal(statement.as_string(None)).as_string(None)}; "
            f"INSERT INTO oaf_restore_granted VALUES ({s}, {r}); "
            "END IF; END $oaf$;"
        )
    revoke = (
        "DO $oaf$ DECLARE g record; BEGIN "
        "FOR g IN SELECT nsp, rol FROM oaf_restore_granted LOOP "
        "EXECUTE format('REVOKE CREATE ON SCHEMA %I FROM %I', g.nsp, g.rol); "
        "IF has_schema_privilege(g.rol, g.nsp, 'CREATE') THEN "
        "RAISE EXCEPTION 'a momentary CREATE grant survived its revoke'; END IF; "
        "END LOOP; END $oaf$;"
    )
    return "\n".join(grant) + "\n", revoke + "\n"


async def _pg_restore(conninfo: str, dump: Path) -> None:
    """The dump restored in **one transaction**: everything commits, or nothing does.

    ``pg_restore`` only turns the archive into SQL (it connects to nothing); one ``psql`` session
    runs ``BEGIN``, the schemas and their ACLs, the momentary grants, every other object, the
    revokes, and ``COMMIT``. A failure stops ``psql`` (``ON_ERROR_STOP``) before the commit, and a
    ``psql`` that dies -- killed, or killed with this process, since every child dies with its
    parent -- closes a session with an open transaction, which Postgres rolls back. So an
    interrupted restore leaves the database as it found it: database-only.
    """
    env = pg_env(conninfo)
    # `psql` needs its TARGET named: the database name is not a credential, and it is taken from
    # the same parsed conninfo as the rest, so the two cannot disagree.
    target = env.get("PGDATABASE")
    if not target:
        raise RestoreError("the maintenance connection names no database to restore into")
    listing = await _pg_restore_run(env, "list", "--list", str(dump))
    first, second, pairs = split_toc(parse_toc(listing.decode(errors="replace")))
    grant, revoke = bracket_sql(pairs)
    # The list files hold object names and nothing secret. In a private directory anyway, under
    # TMPDIR, so whatever runs `pg_restore` for the operator can be pointed at it.
    with tempfile.TemporaryDirectory(prefix="oaf-restore-") as work:
        lists = []
        for name, chosen in (("schemas.list", first), ("objects.list", second)):
            path = Path(work) / name
            path.write_text("".join(f"{e.line}\n" for e in chosen))
            lists.append(path)
        psql = await asyncio.create_subprocess_exec(
            "psql",
            "--no-psqlrc",
            "--quiet",
            "--no-password",
            "--set=ON_ERROR_STOP=1",
            "--dbname",
            target,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            start_new_session=True,
            preexec_fn=_die_with_parent,
        )
        assert psql.stdin is not None
        broken = False
        try:
            try:
                # A session whose client is gone -- killed with this command -- is ended by the
                # server within a second even while it waits on a lock, rather than at its next
                # read; either way its open transaction is rolled back.
                psql.stdin.write(b"SET client_connection_check_interval = '1s';\nBEGIN;\n")
                await _feed(env, psql.stdin, lists[0], dump)
                psql.stdin.write(grant.encode())
                await _feed(env, psql.stdin, lists[1], dump)
                psql.stdin.write(revoke.encode() + b"COMMIT;\n")
                await psql.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                # psql stopped on an error; its exit status below says so.
                broken = True
            finally:
                psql.stdin.close()
            stderr = await psql.stderr.read() if psql.stderr is not None else b""
            code = await psql.wait()
        finally:
            await _reap(psql)
    if code != 0 or broken:
        # psql's own words, scrubbed: a bare exit status sent the first failure of this kind
        # (a role oaf_maint could not SET to) looking for a client-side cause that was not there.
        raise RestoreError(
            f"the restore transaction failed and was rolled back (psql exited {code}): "
            f"{stderr_excerpt(stderr, env.get('PGPASSWORD'))}"
        )


async def _feed(env: dict[str, str], sink: asyncio.StreamWriter, listed: Path, dump: Path) -> None:
    """The SQL of the entries in ``listed``, streamed from ``pg_restore`` into ``sink``."""
    process = await asyncio.create_subprocess_exec(
        "pg_restore",
        "--file=-",
        "--use-list",
        str(listed),
        str(dump),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
        start_new_session=True,
        preexec_fn=_die_with_parent,
    )
    assert process.stdout is not None and process.stderr is not None
    try:
        while chunk := await process.stdout.read(1 << 16):
            sink.write(chunk)
            await sink.drain()
        stderr = await process.stderr.read()
        code = await process.wait()
    finally:
        await _reap(process)
    if code != 0:
        raise RestoreError(
            f"pg_restore exited {code}: {stderr_excerpt(stderr, env.get('PGPASSWORD'))}"
        )


def _take_locks(conninfo: str) -> psycopg.Connection:
    """A session holding every lock of ``lock_keys``, or a refusal naming the one that is held.

    Released when the session closes, which the caller does in a ``finally``.
    """
    try:
        conn = psycopg.connect(conninfo, autocommit=True)
    except Exception as unexpected:
        raise RestoreError(
            f"the target database could not be locked ({type(unexpected).__name__})"
        ) from None
    held: str | None = None
    try:
        for key in lock_keys():
            row = conn.execute("SELECT pg_try_advisory_lock(hashtext(%s))", (key,)).fetchone()
            if not (row and row[0]):
                held = key
                break
    except Exception as unexpected:
        conn.close()
        raise RestoreError(
            f"the target database could not be locked ({type(unexpected).__name__})"
        ) from None
    if held is not None:
        conn.close()
        raise RestoreError(
            f"the lock {held!r} is held: another restore or a migrate step is running against "
            f"this database. Nothing was written; {DATABASE_ONLY}"
        )
    return conn


def _open_every_backup(sealed: list[Path], passphrase: SecretStr) -> None:
    """Every sealed file opened in memory under ``passphrase``, before anything is written.

    Opening is an authenticated decryption, so this proves the passphrase and the files without
    the database. The opened keys are dropped here; ``restore_from_backup`` reads each file again
    and adds the ``key_check`` comparison that needs the restored database.
    """
    for path in sealed:
        try:
            unseal_backup(path.read_bytes(), passphrase)
        except BackupInvalid:
            raise vault_error("vault.backup_invalid") from None


def _key_files(keys_dir: Path | None) -> set[str]:
    if keys_dir is None or not keys_dir.is_dir():
        return set()
    return {p.name for p in keys_dir.iterdir()}


def _undo(conninfo: str, keys_dir: Path | None, keys_before: set[str]) -> None:
    """Return the target to a database-only install: every schema the restore created dropped,
    every key file it wrote removed. Checked, not assumed."""
    with psycopg.connect(conninfo, autocommit=True) as conn:
        for schema in _module_schemas_on(conn):
            # The schemas are oaf_owner's, which oaf_maint inherits; a schema's owner drops
            # everything in it, whoever owns each object.
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
        # The restore found `public` in its bootstrap state (the emptiness check refuses
        # anything else), so putting it back that way undoes whatever the dump added to it.
        if _public_drift(conn):
            _reset_public(conn)
        left = _module_schemas_on(conn) + _public_drift(conn)
    if keys_dir is not None:
        for name in sorted(_key_files(keys_dir) - keys_before):
            path = keys_dir / name
            if path.is_file() and not path.is_symlink():
                os.unlink(path)
    stray = sorted(_key_files(keys_dir) - keys_before)
    if left or stray:
        raise RestoreError(f"the failed restore could not be undone: schemas {left}, keys {stray}")


#: ``public`` as bootstrap leaves it: owned by ``pg_database_owner``, which alone holds ``USAGE``
#: and ``CREATE`` (``REVOKE ALL ON SCHEMA public FROM PUBLIC``), ``USAGE`` for the two logins that
#: use pgvector's types (``EXTENSION_USERS``, oaf-api#45), and holding nothing but the objects of
#: the ``vector`` extension bootstrap creates there -- which a restore's ``CREATE EXTENSION IF NOT
#: EXISTS`` then leaves as they are.
#: Each entry is ``grantee:privilege:grantable``: a right held WITH GRANT OPTION is one bootstrap
#: never grants, so it differs.
_PUBLIC_ACL = sorted(
    ["pg_database_owner:CREATE:no", "pg_database_owner:USAGE:no"]
    + [f"{role}:USAGE:no" for role in EXTENSION_USERS]
)
#: Members of the ``vector`` extension alone: an object of any other extension in ``public`` is
#: something the dump (or somebody) added, and is counted.
_NOT_EXTENSION = (
    "NOT EXISTS (SELECT 1 FROM pg_depend x JOIN pg_extension e ON e.oid = x.refobjid "
    "WHERE x.objid = {oid} AND x.deptype = 'e' AND x.classid = '{catalog}'::regclass "
    "AND x.refclassid = 'pg_extension'::regclass AND e.extname = 'vector')"
)
_PUBLIC_STATE = (
    "SELECT pg_get_userbyid(n.nspowner), coalesce((SELECT array_agg(pg_get_userbyid(a.grantee) "
    "|| ':' || a.privilege_type || ':' || CASE WHEN a.is_grantable THEN 'yes' ELSE 'no' END "
    "ORDER BY 1) FROM aclexplode(n.nspacl) a), '{}'), "
    "(SELECT count(*) FROM pg_class c WHERE c.relnamespace = n.oid AND "
    + _NOT_EXTENSION.format(oid="c.oid", catalog="pg_class")
    + "), (SELECT count(*) FROM pg_proc p WHERE p.pronamespace = n.oid AND "
    + _NOT_EXTENSION.format(oid="p.oid", catalog="pg_proc")
    + "), (SELECT count(*) FROM pg_type t WHERE t.typnamespace = n.oid AND "
    + _NOT_EXTENSION.format(oid="t.oid", catalog="pg_type")
    + " AND NOT (t.typelem <> 0 AND NOT "
    + _NOT_EXTENSION.format(oid="t.typelem", catalog="pg_type")
    + ")), (SELECT count(*) FROM pg_operator o WHERE o.oprnamespace = n.oid AND "
    + _NOT_EXTENSION.format(oid="o.oid", catalog="pg_operator")
    + "), (SELECT count(*) FROM pg_collation l WHERE l.collnamespace = n.oid) "
    "FROM pg_namespace n WHERE n.nspname = 'public'"
)


def _public_drift(conn: psycopg.Connection) -> list[str]:
    """How ``public`` differs from its bootstrap state; empty when it does not (or is absent,
    which no bootstrap leaves and the restore does not need)."""
    row = conn.execute(_PUBLIC_STATE).fetchone()
    if row is None:
        return []
    owner, acl, *counts = row
    out = [] if owner == "pg_database_owner" else [f"public is owned by {owner}"]
    if sorted(acl) != _PUBLIC_ACL:
        out.append("public carries privileges bootstrap does not grant")
    kinds = ("relation", "function", "type", "operator", "collation")
    for what, count in zip(kinds, counts, strict=True):
        if count:
            out.append(f"public holds {count} {what}(s)")
    return out


def _reset_public(conn: psycopg.Connection) -> None:
    """``public`` back to its bootstrap state: everything in it dropped, recreated empty, owned by
    ``pg_database_owner``, its rights taken from ``PUBLIC`` as bootstrap takes them."""
    conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
    conn.execute("CREATE SCHEMA public AUTHORIZATION pg_database_owner")
    conn.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
    conn.execute(
        sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(
            sql.SQL(", ").join(sql.Identifier(r) for r in EXTENSION_USERS)
        )
    )
    # The drop took the ``vector`` extension with it. Only the administrator may create it again,
    # which the plain bootstrap every start makes does (``bootstrap._extensions_upgrade``); a
    # maintenance login that may (the extension in ``template1``, or a host that offers it) puts
    # it back now.
    try:
        conn.execute("CREATE EXTENSION IF NOT EXISTS vector SCHEMA public")
    except psycopg.Error:
        pass


def _not_database_only(conninfo: str) -> list[str]:
    """Every way the target is more than bootstrap leaves: module schemas, and ``public`` drift."""
    try:
        with psycopg.connect(conninfo) as conn:
            schemas = _module_schemas_on(conn)
            drift = _public_drift(conn)
    except Exception as unexpected:
        raise RestoreError(
            f"the target database could not be inspected ({type(unexpected).__name__})"
        ) from None
    shown = ", ".join(schemas[:5]) + (", ..." if len(schemas) > 5 else "")
    return ([f"{len(schemas)} schema(s) ({shown})"] if schemas else []) + drift


def _module_schemas_on(conn: psycopg.Connection) -> list[str]:
    rows = conn.execute(
        "SELECT nspname FROM pg_namespace WHERE nspname NOT IN ('public', "
        "'information_schema') AND nspname NOT LIKE 'pg\\_%' ORDER BY 1"
    ).fetchall()
    return [str(r[0]) for r in rows]


def _module_schemas(conninfo: str) -> list[str]:
    """The schemas in the target database beyond Postgres' own and ``public``."""
    try:
        with psycopg.connect(conninfo) as conn:
            return _module_schemas_on(conn)
    except Exception as unexpected:
        raise RestoreError(
            f"the target database could not be inspected ({type(unexpected).__name__})"
        ) from None


async def restore(
    *,
    src: Path,
    conninfo: str,
    passphrase: SecretStr,
    vault: MasterKeys,
    files: RestoreObjects,
    services: RestoreServices | None,
    compose_files: Sequence[Path],
    guard: Callable[[], list[str]] | None = None,
    keys_dir: Path | None = None,
) -> RestoreResult:
    """Restore ``src`` onto a fresh install: Postgres, database-level state, keys, objects, then
    the guard.

    ``vault``, ``files`` and ``guard`` are injected so the command can be driven without a running
    install. ``services`` and ``compose_files`` are the install's compose project and files: first
    boot runs through them and this install's tokens are registered from them (oaf-api#593).
    ``services=None`` is for a caller that drives the steps without an install (the tests); it
    still forgets the restored identities and registers nothing, so it is never what the operator's
    command passes. ``keys_dir`` is the master-key directory ``vault`` writes into: a failed restore
    removes what it wrote there, and what it wrote into ``files``' store.
    """
    manifest = read_manifest(src)
    if manifest.get("format") != BACKUP_FORMAT:
        raise RestoreError(
            f"{MANIFEST_NAME} is format {manifest.get('format')!r}, which carries no object store; "
            f"a restore brings back the files its rows name, so it needs a format "
            f"{BACKUP_FORMAT} set"
        )
    listed = object_index_count(src)
    if listed != manifest.get("object_count"):
        raise RestoreError(
            f"{MANIFEST_NAME} states {manifest.get('object_count')!r} object(s) and the set's "
            f"index lists {listed}. A set is restored whole or not at all."
        )
    sealed = sealed_files(src)
    # **The set must be whole.** `read_manifest` checks the format and the dump; without this, a
    # set whose sealed files had been deleted -- or never finished being written -- restored
    # "successfully" with keys missing, and the gap showed up much later as data that would not
    # open. The manifest states the count, so the two are compared rather than trusted
    # separately. Found in review.
    expected = manifest.get("sealed_key_count")
    if not isinstance(expected, int) or expected != len(sealed):
        raise RestoreError(
            f"{MANIFEST_NAME} states {expected!r} sealed master-key backup(s) and {len(sealed)} "
            f"are present in {KEYS_DIR}/. A set is restored whole or not at all: a missing key is "
            f"not discovered until something encrypted under it has to open."
        )

    # **The passphrase, proved before anything is touched.** See the module docstring.
    _open_every_backup(sealed, passphrase)

    # **One critical section from the emptiness check to the end** (see the module docstring).
    lock = await asyncio.to_thread(_take_locks, conninfo)
    try:
        return await _locked_restore(
            src=src,
            conninfo=conninfo,
            passphrase=passphrase,
            vault=vault,
            files=files,
            guard=guard,
            keys_dir=keys_dir,
            manifest=manifest,
            sealed=sealed,
            services=services,
            compose_files=compose_files,
        )
    finally:
        await asyncio.to_thread(lock.close)


async def _locked_restore(
    *,
    src: Path,
    conninfo: str,
    passphrase: SecretStr,
    vault: MasterKeys,
    files: RestoreObjects,
    guard: Callable[[], list[str]] | None,
    keys_dir: Path | None,
    manifest: dict[str, object],
    sealed: list[Path],
    services: RestoreServices | None,
    compose_files: Sequence[Path],
) -> RestoreResult:
    # **A database-only install, or nothing.** Checked under the locks and before the first
    # write, so a refusal leaves the target exactly as it was found.
    present = await asyncio.to_thread(_not_database_only, conninfo)
    if present:
        raise RestoreError(
            f"the target database is not as bootstrap left it: {'; '.join(present)}; "
            f"{DATABASE_ONLY}"
        )
    # **And an empty object store.** Restored objects land at the keys the restored rows build;
    # one already there is not this set's, and a restore that merged into it would leave the
    # install holding objects no backup describes.
    stored = await files.store_object_count()
    if stored:
        raise RestoreError(
            f"the object store already holds {stored} object(s); a restore goes into an empty "
            f"one (OAF_FILES_DIR on a fresh install)"
        )
    keys_before = _key_files(keys_dir)
    restored = RestoredObjects()
    try:
        return await _restore_steps(
            src=src,
            conninfo=conninfo,
            passphrase=passphrase,
            vault=vault,
            files=files,
            restored=restored,
            guard=guard,
            manifest=manifest,
            sealed=sealed,
            services=services,
            compose_files=compose_files,
        )
    except BaseException:
        # Anything after the first write: back to a database-only install and an empty store,
        # then the original failure. **Every step is attempted whatever the others did** -- an
        # object that could not be removed must not leave the restored database and master keys
        # in place -- and every failure is reported together, alongside the original rather than
        # instead of it.
        problems = await _undo_all(files, restored, conninfo, keys_dir, keys_before)
        if problems:
            raise RestoreError(
                f"the restore failed and could not be fully undone: {'; '.join(problems)}; "
                "start again from an empty database and an empty object store"
            ) from None
        raise


async def _undo_all(
    files: RestoreObjects,
    restored: RestoredObjects,
    conninfo: str,
    keys_dir: Path | None,
    keys_before: set[str],
) -> list[str]:
    """The objects this restore created, then the database and the key files: each attempted,
    each failure named (by type only where a driver could quote its connection string)."""
    problems: list[str] = []
    try:
        left = await files.undo_restored(restored)
        if left:
            problems.append(f"{left} restored object(s) could not be removed")
    except Exception as failed:  # noqa: BLE001 - reported below, never swallowed
        problems.append(f"the restored objects could not be removed ({type(failed).__name__})")
    try:
        await asyncio.to_thread(_undo, conninfo, keys_dir, keys_before)
    except RestoreError as failed:
        problems.append(str(failed))
    except Exception as failed:  # noqa: BLE001 - the driver's message can quote the conninfo
        problems.append(f"the database and keys could not be undone ({type(failed).__name__})")
    return problems


async def _restore_steps(
    *,
    src: Path,
    conninfo: str,
    passphrase: SecretStr,
    vault: MasterKeys,
    files: RestoreObjects,
    restored: RestoredObjects,
    guard: Callable[[], list[str]] | None,
    manifest: dict[str, object],
    sealed: list[Path],
    services: RestoreServices | None,
    compose_files: Sequence[Path],
) -> RestoreResult:
    record_id = uuid.uuid4()
    started_at = datetime.now(UTC)
    engine = login_engine(conninfo)
    restored_keys = 0
    objects = ObjectRestoreReport()
    try:
        # 1. Postgres first -- the keys cannot be validated without `master_keys` (ADR 0016 7).
        await _pg_restore(conninfo, src / DUMP_NAME)

        # The record is opened only now: before the dump there is no table to write it to, this
        # being a fresh install. So an interrupted restore is visible in the dump's own state
        # rather than in a row that could not exist yet.
        await _record(engine, _OPEN_RECORD, {"id": record_id, "started_at": started_at})

        # 2. The database-level state a dump does not carry. Bootstrap's own function, not a copy.
        await asyncio.to_thread(_reapply_database_state, conninfo)

        # 2b. The old install's service identities, forgotten (see the module docstring). Before
        #     anything could authenticate with one, and registering nothing.
        forgotten = await asyncio.to_thread(_forget_service_identities, conninfo)

        # 3. The master keys. Fail on the first, so a wrong passphrase leaves nothing written.
        for path in sealed:
            # The vault's own refusals are meaningful (`vault.backup_invalid`,
            # `vault.key_not_found`) and are let through. Anything else is wrapped: a driver
            # underneath can quote its connection string, and this call is the one that holds the
            # passphrase, so an unexpected exception must not carry either out of here.
            try:
                await vault.restore_from_backup(path.read_bytes(), passphrase)
            except ApiError:
                raise
            except Exception as unexpected:
                raise RestoreError(
                    f"a sealed master-key backup could not be restored "
                    f"({type(unexpected).__name__})"
                ) from None
            restored_keys += 1

        # 4. The objects the restored rows reference, each at the key its row builds. A row whose
        #    object did not come back whole refuses the restore (see the module docstring).
        try:
            objects = await files.restore_objects(
                BackupTarget(uri=str(src / OBJECTS_DIR)), restored=restored
            )
        except BackupObjectsInvalid as bad:
            raise RestoreError(f"{OBJECTS_DIR}/: {bad}") from None
        except ApiError as refused:
            raise RestoreError(f"the object store refused a write ({refused.code})") from None
        if objects.missing:
            raise RestoreError(
                f"{objects.missing} file(s) or installation object(s) the restored rows name did "
                f"not come back whole from {OBJECTS_DIR}/ (absent, not matching the set's index "
                f"or their row, or their key already holding an object this restore did not "
                f"write, which is left alone); nothing is kept"
            )

        # 5. The guard. A finding refuses the restore rather than reporting a success with a note.
        findings = tuple(
            guard() if guard is not None else await asyncio.to_thread(_run_guard, conninfo)
        )

        # 6. This install's service tokens: first boot writes them and registers none, then they
        #    are registered as oaf_maint by `upgrade`'s own step. Only after a clean guard, so a
        #    refused restore never ran first boot against the database it is about to drop.
        registered: tuple[str, ...] = ()
        if services is not None and not findings:
            registered = await _register_this_installs_tokens(conninfo, services, compose_files)
        finished_at = datetime.now(UTC)
        await _record(
            engine,
            _CLOSE_RECORD,
            {
                "id": record_id,
                "finished_at": finished_at,
                "result": "ok" if not findings else "failed",
                "report": json.dumps(
                    {
                        "format": manifest.get("format"),
                        "sealed_keys_restored": restored_keys,
                        "objects_restored": objects.objects,
                        "objects_unreferenced": restored.unreferenced,
                        "guard_findings": len(findings),
                        "service_identities_forgotten": forgotten,
                        "service_tokens_registered": list(registered),
                    }
                ),
            },
        )
        if findings:
            raise RestoreError(
                f"the guard reported {len(findings)} finding(s) after the restore: "
                + "; ".join(findings[:5])
            )
    finally:
        await engine.dispose()

    return RestoreResult(
        record_id=record_id,
        sealed_keys_restored=restored_keys,
        guard_findings=findings,
        objects_restored=objects.objects,
        identities_forgotten=forgotten,
        tokens_registered=registered,
    )


def _forget_service_identities(conninfo: str) -> int:
    """Delete every restored row of ``oaf.service_identities``, as ``oaf_maint``; the count.

    ``oaf_maint`` may: it is a member of ``oaf_owner``, who owns the table (ADR 0010 point 7a).
    Nothing is inserted -- registering is M1's writer's, through ``register_missing_tokens``.
    """
    try:
        with psycopg.connect(conninfo) as conn:
            conn.execute(_FORGET_IDENTITIES[0])
            deleted = conn.execute(_FORGET_IDENTITIES[1]).rowcount
        return int(deleted)
    except Exception as unexpected:
        raise RestoreError(
            f"the restored service identities could not be removed ({type(unexpected).__name__})"
        ) from None


async def _register_this_installs_tokens(
    conninfo: str, services: RestoreServices, files: Sequence[Path]
) -> tuple[str, ...]:
    """First boot once, then ``upgrade``'s registration step over the tokens it wrote.

    The set the compose file declares is read apart from the hashes, as ``upgrade`` does, so a
    writer that wrote fewer tokens is a refusal and never a short success.
    """
    try:
        await services.run_first_boot(files)
        expected = await services.expected_tokens(files)
        hashes = await services.token_hashes(files)
        unhashed = sorted(expected - set(hashes))
        if unhashed:
            raise RestoreError(
                f"the install declares service tokens {unhashed} and first boot left none to "
                "register; those services could not authenticate"
            )
        tokens = await asyncio.to_thread(register_missing_tokens, conninfo, hashes)
    except MaintenanceError as failed:
        raise RestoreError(f"registering this install's service tokens: {failed}") from None
    if tokens.get("kept") or set(tokens) - {"registered", "already_registered", "kept"}:
        # Nothing restored holds an identity any more, so another hash here was registered by
        # something else since the restore began: refused, and the restore undone.
        raise RestoreError(
            "a service already held another identity when this install's tokens were registered: "
            f"{sorted(tokens.get('kept', []))}; nothing is kept"
        )
    return tuple(sorted(tokens.get("registered", []) + tokens.get("already_registered", [])))


def _reapply_database_state(conninfo: str) -> None:
    """``apply_database_grants`` against the restored database, as the connected role.

    psycopg quotes its whole input connection string in some errors, so nothing it raises is
    allowed out of here with its message attached. Found in review.
    """
    try:
        _apply(conninfo)
    except RestoreError:
        raise
    except Exception as unexpected:
        raise RestoreError(
            f"the database-level state could not be reapplied ({type(unexpected).__name__})"
        ) from None


def _apply(conninfo: str) -> None:
    with psycopg.connect(conninfo, autocommit=True) as conn:
        database = conn.execute("SELECT current_database()").fetchone()[0]  # type: ignore[index]
        apply_database_grants(conn, database, roster())


def _run_guard(conninfo: str) -> list[str]:
    """The guard's findings against the restored database. Empty means clean.

    A **SQLAlchemy** connection, which is what ``check`` takes -- mypy caught this as a psycopg
    one, which would have failed at the first statement. Built the same way ``login_engine``
    builds its async one, since a conninfo is not a SQLAlchemy URL and ``make_url`` refuses it.
    """
    engine = sa_create_engine("postgresql+psycopg://", connect_args=conninfo_to_dict(conninfo))
    try:
        with engine.connect() as conn:
            return check(conn, MANIFEST, phase=CURRENT_PHASE)
    finally:
        engine.dispose()
