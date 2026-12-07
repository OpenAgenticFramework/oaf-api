# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin rollback``: the pre-upgrade backup back as the live database (contract M17 2b).

One action, in the order ADR 0010 point 7a gives it:

1. **find the pre-upgrade backup of the most recent upgrade**, and verify it: the set opens, it
   holds every sealed key its manifest states, the previous compose files exist, and the
   passphrase opens every sealed key. Any failure is ``rollback.no_backup`` (or
   ``vault.backup_invalid``) with nothing stopped -- and **never a fall-back to an older set**,
   which would silently undo a later upgrade as well;
2. stop every service but the database (the upgraded release's compose files, from the record);
3. create ``oaf_restore_<timestamp>`` and restore the backup's dump into it;
4. **reapply the database-level state a dump does not carry** -- ``restore``'s own function;
5. **run the guard on it.** A finding refuses the rollback before the swap: the live database is
   untouched, the copy is dropped, and the services that were running are started again;
6. **swap the database names** in one shielded thread call with its own recovery: the live one
   becomes ``<name>_replaced_<timestamp>`` (kept until the operator drops it) and the copy takes
   its name. Whether the swap happened is then read from the database names that exist, never
   from a flag, so an interruption between the renames is repaired rather than recorded wrongly;
7. **restore the set's sealed master keys** onto the install's key volume through M3's
   ``restore_from_backup``, as ``restore`` does, so the restored database's keys are present --
   and only then is the upgrade marked rolled back, so a rollback that failed before this point
   (a key M3 refused) can be run again;
8. start the **previous** release, and record ``ok`` only once its migrate steps exited 0 and its
   services are up.

There are no down-migrations: the previous release starts on the schema it was backed up with.

**Where the record goes.** The run's row is opened in the live database. After the swap that
database is the replaced one, so the row is closed there and a finished copy is written into the
database that is now live -- the history the operator reads is in the database they are using. The
upgrade's own row came back with the dump as it was before the backup (no backup named); its full
report is carried into the copy before the swap, and it is closed as ``failed`` with
``rolled_back_by`` only after the keys are back. Every database this command may drop is one it
created: names carry a random suffix, and a name that was already taken is never dropped.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from psycopg.conninfo import make_conninfo
from pydantic import SecretStr

from oaf_api.m03_vault.lifecycle import BackupInvalid, unseal_backup
from oaf_api.m17_setup.commands.backup import DUMP_NAME
from oaf_api.m17_setup.commands.maintenance import (
    MaintenanceError,
    Ownership,
    Record,
    Services,
    connect,
    create_owned,
    database_exists,
    database_name,
    database_names,
    drop_database,
    guarded,
    rename_database,
)
from oaf_api.m17_setup.commands.restore import RestoreError, read_manifest, sealed_files

__all__ = ["RESTORE_PREFIX", "RollbackRefused", "RollbackResult", "restore_name", "rollback"]

#: ADR 0010 point 7a's name for the database a rollback restores into.
RESTORE_PREFIX = "oaf_restore_"

RestoreInto = Callable[[str, Path], Awaitable[None]]
ReapplyState = Callable[[str], None]
Guard = Callable[[str], list[str]]
#: The sealed master keys of the set, put back on the install's key volume (``restore``'s step 3).
RestoreKeys = Callable[[list[bytes], SecretStr], Awaitable[int]]


class RollbackRefused(Exception):
    """The rollback did not happen. ``code`` is the contract's message key."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(code)


@dataclass(frozen=True)
class RollbackResult:
    record_id: str
    restored_from: Path
    replaced_database: str
    live_database: str


@dataclass(frozen=True)
class PreUpgrade:
    """What the newest usable ``upgrade`` record says."""

    record_id: str
    backup: Path
    previous_compose: list[Path]
    target_compose: list[Path]
    from_version: str | None
    to_version: str | None
    sealed: list[Path] = field(default_factory=list)
    #: The upgrade record's report as the live database holds it, carried into the copy.
    report: dict[str, Any] = field(default_factory=dict)


def run_suffix() -> str:
    """Eight random hex digits: a name two runs in one second cannot share."""
    return secrets.token_hex(4)


def restore_name(now: datetime, suffix: str) -> str:
    return f"{RESTORE_PREFIX}{now.astimezone(UTC):%Y%m%d%H%M%S}_{suffix}"


def replaced_name(live: str, now: datetime, suffix: str) -> str:
    name = f"{live}_replaced_{now.astimezone(UTC):%Y%m%d%H%M%S}_{suffix}"
    if len(name.encode()) > 63:
        # Postgres truncates an identifier silently at 63 bytes; a truncated name could collide.
        raise MaintenanceError(f"{name!r} is longer than a database name may be")
    return name


_LATEST_UPGRADE = (
    "SELECT id, from_version, to_version, report FROM m17_setup.maintenance_records"
    " WHERE kind = 'upgrade' ORDER BY started_at DESC, id DESC LIMIT 1"
)


def find_pre_upgrade(conninfo: str) -> PreUpgrade:
    """The backup of **the most recent upgrade**, verified, or ``rollback.no_backup``.

    Only the most recent: an older upgrade's backup is a state from before a later upgrade, and
    restoring it would silently undo that one too. So if the latest upgrade's set is gone, does
    not open, is short of its manifest, or its previous compose files are missing, the rollback
    refuses -- it never falls back to an older set. An upgrade this command already rolled back
    (its row carries ``rolled_back_by``) is not rolled back twice.
    """

    def run() -> tuple[Any, ...] | None:
        with connect(conninfo) as conn:
            row = conn.execute(_LATEST_UPGRADE).fetchone()
        return None if row is None else tuple(row)

    row: tuple[Any, ...] | None = guarded("reading the latest upgrade record", run)
    if row is None:
        raise RollbackRefused("rollback.no_backup", "no upgrade has been recorded")
    record_id, from_version, to_version, report = row
    report = report if isinstance(report, dict) else json.loads(report or "{}")

    def refuse(why: str) -> RollbackRefused:
        return RollbackRefused("rollback.no_backup", f"the most recent upgrade ({record_id}) {why}")

    if report.get("rolled_back_by"):
        raise refuse(f"was already rolled back by {report['rolled_back_by']}")
    out = (report.get("backup") or {}).get("out")
    if not out:
        raise refuse("recorded no backup (it stopped before taking one)")
    backup = Path(str(out))
    try:
        manifest = read_manifest(backup)
    except RestoreError as unusable:
        raise refuse(f"has a backup that does not open: {unusable}") from None
    sealed = sealed_files(backup)
    if manifest.get("sealed_key_count") != len(sealed):
        raise refuse(
            f"has a backup whose manifest states {manifest.get('sealed_key_count')!r} sealed "
            f"master-key backup(s) and {len(sealed)} are present"
        )
    previous = [Path(p) for p in report.get("previous_compose") or []]
    missing = [str(p) for p in previous if not p.is_file()]
    if not previous or missing:
        raise refuse(f"recorded previous compose file(s) that are missing: {missing}")
    return PreUpgrade(
        record_id=str(record_id),
        backup=backup,
        previous_compose=previous,
        target_compose=[Path(p) for p in report.get("target_compose") or []],
        from_version=from_version,
        to_version=to_version,
        sealed=sealed,
        report=report,
    )


_CLOSE_UPGRADE = (
    "UPDATE m17_setup.maintenance_records SET finished_at = greatest(now(), started_at),"
    " result = 'failed', report = report || jsonb_build_object('rolled_back_by', %s::text)"
    " WHERE id = %s"
)


def swap(conninfo: str, *, live: str, target: str, replaced: str) -> None:
    """Both renames in one call, with the recovery inside it.

    Run in one thread and shielded by the caller, so a cancellation cannot land between the two
    renames and leave the install with no database of its name. A failure of the second rename is
    repaired from the names that exist (``settle_names``), not from what this code believes it did.
    """
    try:
        rename_database(conninfo, via=target, old=live, new=replaced)
        rename_database(conninfo, via=replaced, old=target, new=live)
    except MaintenanceError:
        settle_names(conninfo, live=live, target=target, replaced=replaced)
        raise


def settle_names(conninfo: str, *, live: str, target: str, replaced: str) -> str:
    """``"swapped"`` or ``"original"``, decided from the databases that exist now -- and if the
    live name is missing while the replaced database exists, the replaced one is put back under the
    live name first. Idempotent: running it again on a settled state changes nothing."""
    names = database_names(conninfo, [live, target, replaced])
    if live in names:
        return "swapped" if replaced in names and target not in names else "original"
    if replaced in names and target in names:
        rename_database(conninfo, via=target, old=replaced, new=live)
        return "original"
    raise MaintenanceError(
        f"no database is named {live!r} and {replaced!r} cannot be put back; found {sorted(names)}"
    )


async def rollback(
    *,
    conninfo: str,
    passphrase: SecretStr,
    services: Services,
    restore_into: RestoreInto,
    reapply_state: ReapplyState,
    guard: Guard,
    restore_keys: RestoreKeys,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> RollbackResult:
    """Roll back to the latest pre-upgrade backup; ``RollbackRefused`` when it cannot."""
    live = database_name(conninfo)
    if live.startswith(RESTORE_PREFIX):
        raise MaintenanceError(f"the maintenance login is attached to {live!r}, a restore copy")
    pre = find_pre_upgrade(conninfo)
    # The passphrase is proved against every sealed key BEFORE anything stops: a wrong one found
    # after the swap would leave a rolled-back database whose keys cannot be put back.
    blobs = [p.read_bytes() for p in pre.sealed]
    for index, blob in enumerate(blobs):
        try:
            await asyncio.to_thread(unseal_backup, blob, passphrase)
        except BackupInvalid:
            raise RollbackRefused(
                "vault.backup_invalid",
                f"sealed master-key backup {index:03d} of {pre.backup} does not open with this "
                f"passphrase; nothing was stopped",
            ) from None

    started_at = clock()
    suffix = run_suffix()
    target = restore_name(started_at, suffix)
    replaced = replaced_name(live, started_at, suffix)
    record = Record.new("rollback", started_at, pre.to_version, pre.from_version)
    report: dict[str, Any] = record.report
    report.update(
        {
            "upgrade_record": pre.record_id,
            "restored_from": str(pre.backup),
            "restore_database": target,
            "previous_compose": [str(p) for p in pre.previous_compose],
            "steps": [],
        }
    )
    await record.open(conninfo)
    result = "failed"
    reached_swap = False
    state = "original"
    owned = Ownership()
    stop_files = pre.target_compose or pre.previous_compose
    try:
        report["stopped"] = await services.stop(stop_files)
        report["steps"].append("stopped")

        # 3. Restore into a database of its own. The live one is not touched until the swap.
        try:
            await create_owned(conninfo, target, owned)
            target_conninfo = make_conninfo(conninfo, dbname=target)
            await restore_into(target_conninfo, pre.backup / DUMP_NAME)
            report["steps"].append("restored")
            # 4. What a dump does not carry.
            await asyncio.to_thread(reapply_state, target_conninfo)
            report["steps"].append("database_state_reapplied")
            # 5. The guard. A finding refuses before the swap.
            findings = await asyncio.to_thread(guard, target_conninfo)
            report["guard_findings"] = findings
            report["steps"].append("guarded")
            if findings:
                raise RollbackRefused(
                    "upgrade.guard_failed",
                    f"the guard reported {len(findings)} finding(s) on the restored copy; the "
                    f"live database was not touched: " + "; ".join(findings[:5]),
                )
            # The upgrade's own row came back with the dump, as it was before the backup was
            # taken -- so without the backup it names. Its full report is written into the copy,
            # still open, so a rollback that fails after the swap (a key M3 refuses) can be run
            # again against the database that is then live. It is marked rolled back only at
            # the end, once the swap and the keys have both succeeded.
            await asyncio.to_thread(
                guarded,
                "carrying the upgrade's record into the restored copy",
                lambda: _carry_upgrade(target_conninfo, pre),
            )

            # 6. The swap: one thread call, shielded, with its own recovery.
            reached_swap = True
            task = asyncio.ensure_future(
                asyncio.to_thread(swap, conninfo, live=live, target=target, replaced=replaced)
            )
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                # Let the renames (or their recovery) finish before unwinding.
                with contextlib.suppress(Exception):
                    await task
                raise
        finally:
            if reached_swap:
                state = await asyncio.to_thread(
                    settle_names, conninfo, live=live, target=target, replaced=replaced
                )
            if state != "swapped" and owned.created:
                # Only a copy this run created is dropped -- never a database whose name was
                # already taken. After a swap the copy's name no longer exists.
                try:
                    await asyncio.to_thread(drop_database, conninfo, target, prefix=RESTORE_PREFIX)
                    report["restore_database_dropped"] = not await asyncio.to_thread(
                        database_exists, conninfo, target
                    )
                except MaintenanceError as left:
                    report["restore_database_dropped"] = False
                    report["drop_failure"] = str(left)
        report["replaced_database"] = replaced
        report["steps"].append("swapped")

        # 7. The master keys from the same set, as `restore` does: the restored database's keys
        #    must be on the volume, and a file already there is never replaced (M3's rule).
        report["keys_restored"] = await restore_keys(blobs, passphrase)
        report["steps"].append("keys_restored")
        # Now, and only now, the upgrade is rolled back: a failure before this point leaves the
        # upgrade's record (in the database that is live) able to be rolled back again.
        await asyncio.to_thread(
            guarded,
            "marking the upgrade rolled back",
            lambda: _close_upgrade(conninfo, pre.record_id, str(record.id)),
        )
        report["steps"].append("upgrade_marked")

        # 8. The previous release, and only `ok` once it is up.
        await services.start(pre.previous_compose)
        report["steps"].append("started_previous")
        await services.wait_ready(pre.previous_compose)
        report["steps"].append("previous_ready")
        result = "ok"
    except RollbackRefused as refused:
        report["failure"] = f"{refused.code}: {refused.detail}"
        await _restart_after_refusal(services, stop_files, report, state == "swapped")
        raise
    except MaintenanceError as failed:
        report["failure"] = str(failed)
        raise
    except Exception as failed:
        report["failure"] = type(failed).__name__
        raise
    except BaseException:
        result = "interrupted"
        raise
    finally:
        finished = clock()
        if state == "swapped":
            # The row opened at the start is in the database that is now the replaced one.
            await record.close(make_conninfo(conninfo, dbname=replaced), result, finished)
            await record.insert_finished(conninfo, result, finished)
        else:
            await record.close(conninfo, result, finished)

    return RollbackResult(
        record_id=str(record.id),
        restored_from=pre.backup,
        replaced_database=replaced,
        live_database=live,
    )


_CARRY_UPGRADE = (
    "UPDATE m17_setup.maintenance_records SET report = %s::jsonb, finished_at = NULL,"
    " result = NULL WHERE id = %s AND kind = 'upgrade'"
)
_INSERT_UPGRADE = (
    "INSERT INTO m17_setup.maintenance_records"
    " (id, kind, from_version, to_version, started_at, report)"
    " VALUES (%s, 'upgrade', %s, %s, now(), %s::jsonb)"
)


def _carry_upgrade(conninfo: str, pre: PreUpgrade) -> None:
    with connect(conninfo) as conn:
        body = json.dumps(pre.report)
        if conn.execute(_CARRY_UPGRADE, (body, pre.record_id)).rowcount == 0:
            conn.execute(_INSERT_UPGRADE, (pre.record_id, pre.from_version, pre.to_version, body))


def _close_upgrade(conninfo: str, upgrade_id: str, rollback_id: str) -> None:
    with connect(conninfo) as conn:
        conn.execute(_CLOSE_UPGRADE, (rollback_id, upgrade_id))


async def _restart_after_refusal(
    services: Services, files: list[Path], report: dict[str, Any], swapped: bool
) -> None:
    """A refused rollback changed nothing, so what was running is started again."""
    if swapped or not report.get("steps"):
        return
    try:
        await services.start(files)
        report["steps"].append("restarted_current")
    except MaintenanceError as again:
        report["restart_failed"] = str(again)
