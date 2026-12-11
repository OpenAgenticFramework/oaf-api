# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin backup``: Postgres, then the objects, then the sealed master-key backups (M17 2b).

**Order is part of the contract, not an implementation detail.** Postgres is dumped **first**, then
the objects the dump's rows reference are copied (still sealed), then the sealed master-key backups
are collected (M17 section 2b; 6.15 *backup*; P2-9c). A set whose keys were read first would carry
keys for a database state that had not been captured yet, and on a restore that gap is silent: the
rows are older than the keys that are supposed to open them.

**The objects are the dump's, not the store's** (oaf-api#34). The dump runs in a snapshot this
command exports (``pg_export_snapshot()``, held open in its own transaction until both readers have
used it; ``pg_dump --snapshot``), and M18's ``backup_objects`` reads which objects the rows
reference **in that same snapshot**. So the set carries exactly the objects its dump names: one
stored after the snapshot is in neither; one deleted after it is in the dump and still in the store,
because M18 keeps deleted bytes and keys for ``purge_grace`` (24 hours). That holds only while the
window is shorter than the grace, so **a backup whose window reaches the grace is refused**: it
exits non-zero, says so, closes its record ``failed`` with the window and the grace in the report,
and writes no manifest -- so ``restore`` refuses what it left as "not a backup set". Every object
the snapshot references must come out whole, or the backup is refused the same way.

**Nothing in the set opens without the sealed master-key backup and its passphrase** (ADR 0016).
The objects are copied as the store holds them, sealed under keys that live only in the dump,
wrapped under tenant keys wrapped under a master key; the set's object index carries keys, sizes
and digests of the sealed bytes, never plaintext and never a key.

**What this command never decides: which keys travel.** ``M03.sealed_backups_for_backup_command``
returns the sealed backup of every master key still within retention and **never** a retired key
past R (ADR 0016 point 7) -- because a backup set carrying one would carry the means to undo the
crypto-shred of point 6. That filter lives there and is not repeated here: a second copy of a
security rule is a second thing to get wrong, and the copy that drifts is the one nobody is
reading. This command writes out exactly what it is handed, and the test asserts that through
*this command's output* rather than by calling M03, so it measures the integration and not M03.

**The on-disk layout, stated because two tickets build on it** (oaf-api#135, #136):

```
<out>/
  manifest.json            # format, record_id, started_at, finished_at, postgres, sealed_key_count,
                           # objects, object_count, object_bytes
  postgres.dump            # pg_dump custom format, taken first, in the exported snapshot
  objects/                 # M18's: every object the snapshot references, still sealed (format 2)
    index.json             #   [{key, size, sha256}] of the sealed bytes, sorted by key
    tenants/<tenant>/<salt>/<file>
    installation/<kind>/<id>
  master-keys/
    000.sealed             # one per key still within R, in the order M03 returned them
    001.sealed
```

**It records no database name, deliberately.** A restore goes into whatever database its own
connection names, so a name here would be a field nothing reads -- and one that could disagree with
the dump beside it after a rename, which is worse than its absence. An earlier version of this
comment claimed one and the writer never wrote it; caught in review, and the comment was corrected
rather than the format widened to match a sentence.

**Why the sealed files are numbered and not named after their key.**
``sealed_backups_for_backup_command`` hands back **bytes and no key ids**, so a name carrying the
key would have to be parsed out of the sealed blob. Deriving a path component from the contents of
a file is the shape ADR 0016 point 7 explicitly guards against on the restore side -- a crafted
backup must not be able to write outside the key directory -- and it buys nothing here: the key id
inside each blob is validated by ``M03.restore_from_backup`` when it is read back, which is the
only place it has to be right. So no part of any path is ever derived from file contents, in either
direction.

The window goes to ``m17_setup.maintenance_records`` as ``kind='backup'``, written by this command
as ``oaf_maint`` (no definer; contract M17 section 2b). **The row is opened before the work and
closed after it**, so an interrupted backup leaves a row with ``finished_at`` and ``result`` both
NULL -- which the table's own ``maintenance_records_finished_whole`` constraint makes the only
half-state it can be in, and which reads as "started, never finished" rather than as a success.

The window-exceeds-purge-grace check (P2-9c, oaf-api#34) is above: the window is from the record's
``started_at``, taken before the snapshot, to the end of the key collection.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

from oaf_kernel.contracts.m18_files import BackupTarget, ObjectBackupReport
from oaf_kernel.db import maintenance_transaction
from oaf_kernel.errors import ApiError
from psycopg.conninfo import conninfo_to_dict
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.sql.elements import TextClause

from oaf_api.db.login import login_engine
from oaf_api.m03_vault.lifecycle import MasterKeys
from oaf_api.m17_setup.commands.dryrun_migrate import scrub
from oaf_api.m17_setup.commands.login_refused import LoginRefused, password_refused
from oaf_api.m18_files.backup import BackupObjectsInvalid, ObjectsMissing

__all__ = [
    "BackupError",
    "BackupObjects",
    "BackupResult",
    "WindowExceedsGrace",
    "backup",
    "pg_env",
    "stderr_excerpt",
]

#: The layout's version. Restore refuses a set it does not understand rather than guessing, and a
#: later change to the layout bumps this instead of hoping every reader copes. Format 2 adds the
#: object store (oaf-api#34); format 1 sets carry none.
BACKUP_FORMAT = 2

MANIFEST_NAME = "manifest.json"
DUMP_NAME = "postgres.dump"
KEYS_DIR = "master-keys"
OBJECTS_DIR = "objects"

_OPEN_RECORD = text(
    "INSERT INTO m17_setup.maintenance_records (id, kind, started_at)"
    " VALUES (:id, 'backup', :started_at)"
)
_CLOSE_RECORD = text(
    "UPDATE m17_setup.maintenance_records"
    " SET finished_at = :finished_at, result = :result, report = CAST(:report AS jsonb)"
    " WHERE id = :id"
)


class BackupError(Exception):
    """The backup could not be taken. Carries no connection string and no passphrase."""


class WindowExceedsGrace(BackupError):
    """The backup took as long as M18 keeps deleted bytes and keys, so it is not consistent."""


class BackupObjects(Protocol):
    """M18's ``FilesMaintenance``, as much of it as a backup uses."""

    async def purge_grace(self) -> timedelta: ...

    async def backup_objects(
        self, destination: BackupTarget, *, snapshot: str | None = None
    ) -> ObjectBackupReport: ...


@dataclass(frozen=True)
class BackupResult:
    """What a run wrote, for the caller and for the test to assert against."""

    out: Path
    record_id: uuid.UUID
    sealed_key_count: int
    started_at: datetime
    finished_at: datetime
    object_count: int = 0


def pg_env(conninfo: str) -> dict[str, str]:
    """libpq's ``PG*`` variables for a child process, carrying the credential **off the argv**.

    One implementation on purpose: ``backup`` and ``restore`` both need it, and a second copy of a
    rule about where a password may appear is a second thing to get wrong. A process's command line
    is world-readable -- ``ps`` shows it to every other user on the host -- so a conninfo holding
    the operator's ``oaf_maint`` password must never be an argument. The environment of a child is
    readable only by its owner and root, which is the same reach the operator's own shell has.

    Every inherited ``PG*`` is dropped first, so an ambient ``PGPASSWORD``, ``PGSERVICE`` or
    ``PGSSLMODE`` cannot redirect or re-credential the connection, and ``PGSERVICEFILE`` and
    ``PGPASSFILE`` are pointed at nothing so no file on the host can either.
    """
    parts = conninfo_to_dict(conninfo)
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    env["PGSERVICEFILE"] = os.devnull
    env["PGPASSFILE"] = os.devnull
    for key, name in (
        ("host", "PGHOST"),
        ("port", "PGPORT"),
        ("user", "PGUSER"),
        ("dbname", "PGDATABASE"),
        ("password", "PGPASSWORD"),
    ):
        value = parts.get(key)
        if value is not None:
            env[name] = str(value)
    return env


#: The most of the one quoted line a refusal prints.
STDERR_QUOTED = 400

#: The line that names the error: the server's ``ERROR``/``FATAL``, or psql's own ``error:``.
_ERROR_LINE = re.compile(r"\b(?:ERROR|FATAL|PANIC):|^(?:psql|pg_restore|pg_dump): error:")
#: A quoted string, which in an error line can be a value from the data (``invalid input syntax
#: for type integer: "<value>"``) as easily as an object name.
_QUOTED = re.compile(r"\"(?:[^\"]|\"\")*\"|'(?:[^']|'')*'")


def stderr_excerpt(stderr: bytes, password: str | None) -> str:
    """The error class a child reported, safe to print -- never what it quoted.

    Only the first ``ERROR``/``FATAL`` line (or psql's, pg_restore's or pg_dump's own ``error:``
    line) is kept. Every quoted string in it is replaced, since a quoted string can be a value
    from the dump's rows, which hold hashes and sealed values; everything after a colon followed
    by a quote goes with it. Every other line -- ``DETAIL``, ``CONTEXT``, ``LINE n:`` and any
    continuation -- is dropped and counted. Then every spelling of the connection's password is
    replaced (the dry run's own ``scrub``), as a second line of defence. Never empty, so a refusal
    always says something.
    """
    lines = [ln.strip() for ln in stderr.decode(errors="replace").splitlines() if ln.strip()]
    first = next((ln for ln in lines if _ERROR_LINE.search(ln)), None)
    if first is None:
        return (
            f"no error line among {len(lines)} line(s) on stderr" if lines else "nothing on stderr"
        )
    redacted = _QUOTED.sub("<quoted>", first)
    for mark in (': "', ": '"):
        if mark in redacted:
            redacted = redacted.split(mark, 1)[0] + ": <quoted>"
    text = scrub(redacted, password or "")[:STDERR_QUOTED]
    if len(lines) > 1:
        text += f" ({len(lines) - 1} other stderr line(s) withheld: they can quote restored data)"
    return text


async def _pg_dump(conninfo: str, target: Path, snapshot: str | None = None) -> None:
    """``pg_dump`` in custom format, with the credential in the child's environment.

    **The connection string is never an argument.** A process's command line is world-readable --
    ``ps`` on the host shows it to every other user -- so a conninfo carrying the operator's
    ``oaf_maint`` password passed as ``pg_dump <conninfo>`` leaks it to anyone with a shell on the
    box, for as long as the dump runs. That is the whole credential ADR 0010 point 7a keeps off the
    secrets volume, so putting it on the command line would hand it over by a different door.

    It goes in the child's environment instead, as libpq's own ``PG*`` variables:
    ``/proc/<pid>/environ``
    is readable only by the process's owner and root, which is the same reach as the operator's own
    shell. ``PGSERVICEFILE`` and ``PGPASSFILE`` are pointed at nothing so no file on the host can
    redirect this connection or supply a different credential, and ``--no-password`` makes a missing
    one an immediate failure rather than a prompt against a closed stdin.
    """
    env = pg_env(conninfo)
    # The snapshot id is not a secret: it names a snapshot, and only a session of this database
    # that can already read it can import it, while the exporting transaction is open.
    extra = [f"--snapshot={snapshot}"] if snapshot is not None else []
    process = await asyncio.create_subprocess_exec(
        "pg_dump",
        "--format=custom",
        "--no-password",
        *extra,
        f"--file={target}",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    _, stderr = await process.communicate()
    if process.returncode != 0:
        # pg_dump's stderr can echo connection details, so it is not forwarded verbatim: this
        # message reaches the install's logs.
        raise BackupError(
            f"pg_dump exited {process.returncode}: {stderr_excerpt(stderr, env.get('PGPASSWORD'))}"
        )


async def _record(engine: AsyncEngine, statement: TextClause, params: dict[str, object]) -> None:
    """One `maintenance_records` write, with the driver's exception **not** allowed out.

    psycopg quotes its whole input connection string in some errors, and SQLAlchemy chains the
    original onto anything raised from the handler -- even with ``from None``, it stays on
    ``__context__``. So the SQLSTATE is read inside the handler and raised outside it, which is
    the shape ``setup_link`` already uses for the same reason. Nothing here carries the
    credential. Found in review.
    """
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
        raise BackupError(f"a maintenance record could not be written (SQLSTATE {sqlstate})")


async def _dump_and_objects(
    engine: AsyncEngine, conninfo: str, out: Path, files: BackupObjects
) -> ObjectBackupReport:
    """``pg_dump`` and M18's object copy, **in one snapshot** (see the module docstring).

    The exporting transaction is held open until both have imported it: ``pg_dump`` at its start,
    M18 at its row read, which comes before any object is copied. It is read-only and commits
    nothing. A failure in it is reported by SQLSTATE only, as ``_record`` does."""
    sqlstate: str | None = None
    report: ObjectBackupReport | None = None
    try:
        async with maintenance_transaction(engine) as conn:
            await conn.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"))
            snapshot = str((await conn.execute(text("SELECT pg_export_snapshot()"))).scalar_one())
            await _pg_dump(conninfo, out / DUMP_NAME, snapshot)
            report = await files.backup_objects(
                BackupTarget(uri=str(out / OBJECTS_DIR)), snapshot=snapshot
            )
    except DBAPIError as exc:
        sqlstate = getattr(exc.orig, "sqlstate", None) or "unknown"
    if sqlstate is not None or report is None:
        raise BackupError(f"the database snapshot could not be held (SQLSTATE {sqlstate})")
    return report


async def backup(
    *,
    out: Path,
    conninfo: str,
    vault: MasterKeys,
    files: BackupObjects,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> BackupResult:
    """Take a backup into ``out``. Postgres first, then the objects, then the sealed master keys.

    ``vault`` is M3's ``MasterKeys``, passed in rather than built here: constructing one needs the
    app's engine, the service login, the master key, the backup directory and three durations
    (``app.py``), and which of those an operator command can reach depends on where it runs --
    which is the open question on oaf-api#134. Taking it as an argument keeps that decision in one
    place instead of guessing at it twice. ``files`` is M18's ``FilesMaintenance`` over the object
    store, for the same reason.
    """
    # **A set is written into a directory this run creates, or not at all.**
    #
    # Reusing one overwrites file by file, so a run carrying fewer keys than the last leaves the
    # surplus behind -- and `restore` enumerates the directory, so a key M3 deliberately left out
    # as past retention comes back. That is the crypto-shred of ADR 0016 point 6 undone by a stale
    # file, which is the one outcome point 7 exists to prevent.
    #
    # **`mkdir` without `exist_ok` is the check.** Testing emptiness first and creating after left
    # a window: two backups into one path -- a host crontab and an operator by hand, which ADR
    # 0010 point 7a describes side by side -- could both find it empty and both proceed, mixing
    # two sets under whichever manifest was written last. A count check cannot catch that, because
    # the mixture can add up. Found in review round 2; the first fix closed ordinary reuse and
    # left the race.
    #
    # So the filesystem adjudicates: exactly one caller creates the directory and the other gets
    # `FileExistsError`. It refuses rather than clearing, because the directory is the operator's
    # and a command that deletes what it finds there is the worse failure -- an operator who
    # pre-made an empty directory is told to name one that does not exist yet, which costs them a
    # word and cannot cost them a set.
    try:
        out.mkdir(parents=True)
    except FileExistsError:
        raise BackupError(
            f"{out} already exists. A backup is written into a directory this run creates: "
            f"reusing one leaves behind any sealed key the new set does not carry, and two runs "
            f"sharing a path can interleave into a set that looks whole. Name a directory that "
            f"does not exist yet."
        ) from None
    keys_dir = out / KEYS_DIR
    keys_dir.mkdir()

    record_id = uuid.uuid4()
    started_at = clock()
    engine = login_engine(conninfo)
    try:
        grace = await files.purge_grace()
        await _record(engine, _OPEN_RECORD, {"id": record_id, "started_at": started_at})

        # 1. Postgres FIRST, then 2. the objects its rows reference, both in one snapshot. See the
        #    module docstring: keys read before the rows they open would describe a database
        #    state this set does not contain, and objects read outside the dump's snapshot would
        #    describe a store state it does not either.
        try:
            objects = await _dump_and_objects(engine, conninfo, out, files)
        except BackupError:
            raise
        except Exception as failed:
            # M18's own refusals carry counts only and an adapter refusal its code; anything else
            # is named by type and never quoted (a driver can quote its connection string).
            if isinstance(failed, ApiError):
                detail = failed.code
            elif isinstance(failed, (ObjectsMissing, BackupObjectsInvalid)):
                detail = str(failed)
            else:
                detail = ""
            raise BackupError(
                f"the object store could not be backed up ({type(failed).__name__}"
                f"{': ' + detail if detail else ''})"
            ) from None

        # 3. Then the sealed master-key backups, exactly as M03 hands them over.
        sealed_list = await vault.sealed_backups_for_backup_command()
        for index, sealed in enumerate(sealed_list):
            # The name is the index. Nothing here is derived from the bytes -- see the docstring.
            (keys_dir / f"{index:03d}.sealed").write_bytes(sealed)

        finished_at = clock()
        window = finished_at - started_at
        if window >= grace:
            # **Loudly, and before the manifest.** Bytes and keys deleted early in the window may
            # have been purged before the copy reached them; the set is not consistent, so it is
            # not left looking like one.
            await _record(
                engine,
                _CLOSE_RECORD,
                {
                    "id": record_id,
                    "finished_at": finished_at,
                    "result": "failed",
                    "report": json.dumps(
                        {
                            "format": BACKUP_FORMAT,
                            "failure": "window_exceeds_grace",
                            "window_seconds": int(window.total_seconds()),
                            "grace_seconds": int(grace.total_seconds()),
                            "out": str(out),
                        }
                    ),
                },
            )
            raise WindowExceedsGrace(
                f"the backup took {window}, which is not shorter than the object store's purge "
                f"grace of {grace}: objects and keys deleted during the window may already be "
                f"gone, so {out} is not a consistent set and has no manifest. Take the backup "
                f"again, faster (a quieter time, a faster disk), or split the object store copy."
            )
        manifest = {
            "format": BACKUP_FORMAT,
            "record_id": str(record_id),
            "started_at": started_at.isoformat(),
            "finished_at": finished_at.isoformat(),
            "postgres": DUMP_NAME,
            "sealed_key_count": len(sealed_list),
            "objects": OBJECTS_DIR,
            "object_count": objects.objects,
            "object_bytes": objects.bytes,
        }
        (out / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")

        await _record(
            engine,
            _CLOSE_RECORD,
            {
                "id": record_id,
                "finished_at": finished_at,
                "result": "ok",
                # An object, which the table's CHECK requires; the window is what 6.15 asks
                # this row to carry.
                "report": json.dumps(
                    {
                        "format": BACKUP_FORMAT,
                        "sealed_key_count": len(sealed_list),
                        "object_count": objects.objects,
                        "object_bytes": objects.bytes,
                        "window_seconds": int(window.total_seconds()),
                        "grace_seconds": int(grace.total_seconds()),
                        "out": str(out),
                    }
                ),
            },
        )
    finally:
        await engine.dispose()

    return BackupResult(
        out=out,
        record_id=record_id,
        sealed_key_count=len(sealed_list),
        started_at=started_at,
        finished_at=finished_at,
        object_count=objects.objects,
    )
