# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-admin restore-drill``: prove a backup restores, without touching the install (M17 2b).

A backup nobody has restored is a backup nobody has (6.15, *restores are tested*). The drill takes
one, restores it somewhere **of its own**, and checks that what came back is what went in and that
the keys open it. ADR 0021's release gate runs it on every release.

**The live install is read, never changed.** Two throwaway targets, both removed whatever happens:

* the database ``oaf_drill_<timestamp>``, created by ``oaf_maint`` on the same server and dropped
  ``WITH (FORCE)`` in ``finally``;
* a key directory made for this run (``0700``) that the sealed master keys are restored into, and
  deleted in ``finally``. **Never the install's master-key volume**: the drill's whole point is that
  it may run against a live install.

The one write to the live database is this command's own ``maintenance_records`` row and the
backup's (contract M17 section 2b), which is where the contract puts the history.

**What it checks**, each a failure on its own:

1. the restore ran (``pg_restore --exit-on-error``) and the database-level state was reapplied;
2. **the guard is clean** on the restored copy;
3. **every row is there.** Every table's row count and digest is read from the live database just
   before and just after the backup; a table that did not change between the two must match the
   restored copy exactly. A table that changed while the backup ran (the backup's own record, a
   worker's queue) is listed as such and is not compared, since no single state of it is known to
   be the one the dump holds -- but it must still exist in the copy. A table the copy lacks, or one
   the copy has that the install does not, is a failure;
4. **every key opens it.** The set must be whole (the manifest's count against the files, as
   ``restore`` checks). Each sealed file is restored through M3's own ``restore_from_backup``,
   which proves the bytes are *that* key against the key check recorded when it was created (ADR
   0016 point 7), against the restored copy; then M3's ``vault_health`` on the copy must find the
   active key's file. A wrong passphrase, a key the copy does not know, or a set without the
   active key each fail here.

5. **every file restores and decrypts** (P2-9c, oaf-api#34). The set's object half must be whole
   (the manifest's ``object_count`` against its index). Then M18's own ``restore_objects`` brings
   the objects back -- from the set, against the **restored copy's** rows, into an object store of
   this run's own (``0700``, deleted in ``finally``; never the install's ``OAF_FILES_DIR``) -- and
   every row's object must come back. Then each is read back from that store: every tenant file is
   **decrypted** under its data key, opened by M3 on the copy with the master keys this run just
   restored (M3's ``DrillFileKeys``, which refuses any database that is not a drill
   copy), and must hash to its row's plaintext digest and size; every installation object must hash
   to its recorded digest. A file the set lacks, one altered in the set, one whose key does not
   open, or one that decrypts to other bytes, is each a failure that names the file id.

6. **every published workflow still runs** (P4-9b, oaf-api#69). M08 is asked, over the restored
   copy, whether every published workflow version's node kinds, built-in tool pins, expression
   language version and box image version are ones this release provides, and whether every
   published workflow's tests pass there (``commands/workflow_checks.py``). Each answer that is
   not yes is a failure naming the workflow and its version -- design 6.15 asks the drill to check
   that "every published workflow runs", so a restored copy holding one that cannot is a restore
   that did not hold. **A workflow test is only run when a runner is supplied**: a run needs an
   orchestrator attached to the copy and the drill has none, so by default every test is reported
   as **not run** and counted as such in the report and in what the command prints. Not as a pass.
   An install that pins a workflow box image of its own must give ``oaf-admin`` the same
   ``OAF_WORKFLOW_IMAGE_VERSION`` it gives the api, or every published version reads as pinned to
   an image this release does not have (``release.py`` says why, and what the report shows).

**What it does not check yet, and who owns it.** Decrypting each secret's value needs every
tenant's context and M3's read path; the drill proves the rows that hold them are byte-identical
and that the keys they are wrapped under are present and genuine.
"""

from __future__ import annotations

import asyncio
import re
import secrets
import shutil
import stat
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from oaf_kernel.audit import AuditEntry
from oaf_kernel.contracts.m18_files import BackupTarget
from oaf_kernel.errors import ApiError
from psycopg.conninfo import make_conninfo
from pydantic import SecretStr
from sqlalchemy.pool import NullPool

from oaf_api.db.login import login_engine
from oaf_api.m03_vault.drill import DRILL_DATABASE_PREFIX, DrillFileKeys, NotADrillCopy
from oaf_api.m03_vault.lifecycle import MasterKeys
from oaf_api.m03_vault.master import LocalFileMasterKey
from oaf_api.m17_setup.commands.backup import DUMP_NAME, KEYS_DIR, OBJECTS_DIR, BackupResult
from oaf_api.m17_setup.commands.maintenance import (
    MaintenanceError,
    Ownership,
    Record,
    checksums,
    create_owned,
    database_exists,
    database_name,
    drop_database,
    hold_lock,
    sweep_abandoned,
)
from oaf_api.m17_setup.commands.restore import (
    RestoreError,
    object_index_count,
    read_manifest,
    sealed_files,
)
from oaf_api.m17_setup.commands.workflow_checks import WorkflowsChecked
from oaf_api.m18_files.backup import BackupObjectsInvalid, RestoredObjects
from oaf_api.m18_files.purge import FilesMaintenance
from oaf_api.m18_files.store_local import LocalDiskStore

__all__ = [
    "DRILL_PREFIX",
    "DrillFailed",
    "DrillResult",
    "FilesChecked",
    "KeysOpened",
    "compare",
    "drill_name",
    "files_checker",
    "m3_keys_opener",
    "restore_drill",
]

#: The drill's own database prefix. Not ``oaf_dryrun_`` -- ``upgrade-check`` sweeps those, and a
#: check started during a drill would drop the drill's copy mid-comparison -- and not
#: ``oaf_restore_``, which is what a rollback leaves behind for the operator to keep.
DRILL_PREFIX = DRILL_DATABASE_PREFIX  # "oaf_drill_": M3's file-key path opens keys on these only

BACKUP_SUBDIR = "backup"

TakeBackup = Callable[[Path], Awaitable[BackupResult]]
RestoreInto = Callable[[str, Path], Awaitable[None]]
ReapplyState = Callable[[str], None]
Guard = Callable[[str], list[str]]


@dataclass(frozen=True)
class KeysOpened:
    """What M3 said about the restored keys: how many it accepted, and whether the vault opens."""

    restored: int
    active_key_file_ok: bool


#: ``(restored copy's conninfo, sealed backups, passphrase, throwaway key directory)``.
OpenKeys = Callable[[str, list[bytes], SecretStr, Path], Awaitable[KeysOpened]]


@dataclass(frozen=True)
class FilesChecked:
    """What came back of the set's objects, and what was read back and decrypted."""

    restored: int
    missing: int
    unreferenced: int
    files_verified: int
    installation_verified: int
    failures: tuple[str, ...]
    store_removed: bool


#: ``(restored copy's conninfo, the set's objects directory, the restored key directory)``.
CheckFiles = Callable[[str, Path, Path], Awaitable[FilesChecked]]

#: ``(restored copy's conninfo)``: what the modules say about the published definitions that came
#: back. Required, so a caller cannot leave the published workflows unchecked by omission.
CheckWorkflows = Callable[[str], Awaitable[WorkflowsChecked]]


class DrillFailed(Exception):
    """The drill ran and the restore did not hold. ``failures`` says each way it did not."""

    def __init__(self, failures: list[str], report: dict[str, Any]) -> None:
        self.failures = failures
        self.report = report
        super().__init__("; ".join(failures[:5]))


@dataclass(frozen=True)
class DrillResult:
    record_id: str
    database: str
    tables_compared: int
    changed_during_backup: list[str] = field(default_factory=list)
    keys_restored: int = 0
    files_verified: int = 0
    workflow_tests_passed: int = 0
    workflow_tests_not_run: int = 0


#: A name this command could have created, and nothing else.
DRILL_NAME = re.compile(rf"{DRILL_PREFIX}\d{{14}}_[0-9a-f]{{8}}")
#: The advisory lock a running drill holds on its copy's name, in the live database, from before
#: the copy exists until after it is dropped (``hold_lock``).
LOCK_NAMESPACE = "oaf-restore-drill:"


def drill_name(now: datetime, suffix: str | None = None) -> str:
    """``oaf_drill_<timestamp>_<8 hex>``: per run, so two drills in one second never share one."""
    tail = suffix if suffix is not None else secrets.token_hex(4)
    return f"{DRILL_PREFIX}{now.astimezone(UTC):%Y%m%d%H%M%S}_{tail}"


def compare(
    before: dict[str, str], after: dict[str, str], restored: dict[str, str]
) -> tuple[list[str], list[str], int]:
    """``(failures, tables changed during the backup, tables compared)``.

    A table is compared only when its digest did not move across the backup, because only then is
    the state the dump holds known. Presence is checked for every table either way.
    """
    failures: list[str] = []
    moved: list[str] = []
    compared = 0
    source = set(before) | set(after)
    for table in sorted(source - set(restored)):
        failures.append(f"{table}: missing from the restored copy")
    for table in sorted(set(restored) - source):
        failures.append(f"{table}: in the restored copy but not in the install")
    for table in sorted(source & set(restored)):
        if before.get(table) != after.get(table):
            moved.append(table)
            continue
        compared += 1
        if restored[table] != before[table]:
            want, got = before[table].split(":", 1)[0], restored[table].split(":", 1)[0]
            failures.append(
                f"{table}: the restored rows differ from the install's ({got} rows, want {want})"
            )
    return failures, moved, compared


async def _discard(_entry: AuditEntry) -> None:
    """The drill's key restores are into a copy that is dropped; there is nothing to audit there,
    and writing "a master key was restored" into the live install would record an event that did
    not happen to it."""


def m3_keys_opener(
    service_conninfo: str,
    *,
    rotation_period: timedelta,
    retention: timedelta,
    grace: timedelta,
) -> OpenKeys:
    """``OpenKeys`` through M3's own code, against the restored copy and a throwaway directory.

    M3's ``MasterKeys`` is built for the copy: ``oaf_maint`` on it as the caller and M3's own
    service login on it for the reads ``restore_from_backup`` and ``vault_health`` make (the two
    logins ``backup`` and ``restore`` already take, for the reason ``_operator_vault`` gives). The
    key store is the throwaway directory, so nothing reaches the install's master-key volume.
    """

    async def open_keys(
        target_conninfo: str, sealed: list[bytes], passphrase: SecretStr, key_dir: Path
    ) -> KeysOpened:
        target = database_name(target_conninfo)
        operator = login_engine(target_conninfo, poolclass=NullPool)
        service = login_engine(make_conninfo(service_conninfo, dbname=target), poolclass=NullPool)
        keys = MasterKeys(
            app=operator,
            service=service,
            master=LocalFileMasterKey(key_dir),
            backup_dir=key_dir,
            kms=False,
            rotation_period=rotation_period,
            retention=retention,
            grace=grace,
            audit=_discard,
        )
        restored = 0
        refusal: str | None = None
        try:
            for index, blob in enumerate(sealed):
                try:
                    await keys.restore_from_backup(blob, passphrase)
                except ApiError as refused:
                    refusal = f"sealed backup {index:03d} was refused ({refused.code})"
                    break
                except Exception as unexpected:  # noqa: BLE001 - named, never forwarded
                    # A driver underneath can quote its connection string, and this call holds
                    # the passphrase: only the type leaves.
                    kind = type(unexpected).__name__
                    refusal = f"sealed backup {index:03d} could not be restored ({kind})"
                    break
                restored += 1
            health = None
            if refusal is None:
                try:
                    health = await keys.vault_health()
                except ApiError as refused:
                    refusal = f"the restored copy's vault could not be read ({refused.code})"
        finally:
            await operator.dispose()
            await service.dispose()
        if refusal is not None:
            raise MaintenanceError(refusal)
        assert health is not None
        return KeysOpened(restored=restored, active_key_file_ok=health.key_file_ok)

    return open_keys


def files_checker() -> CheckFiles:
    """``CheckFiles`` through M18's and M3's own code, against the restored copy.

    M18's ``restore_objects`` runs exactly as ``restore`` runs it, as ``oaf_maint`` on the copy,
    into an object store this run makes and removes. M18's ``verify_objects`` then reads every
    object back from it, and M3's ``DrillFileKeys`` opens each file's data key on the copy under
    the master keys restored into ``key_dir``.
    """

    async def check(target_conninfo: str, objects_dir: Path, key_dir: Path) -> FilesChecked:
        store_dir = _private_dir("oaf-drill-files-")
        engine = login_engine(target_conninfo, poolclass=NullPool)
        refusal: str | None = None
        try:
            store = LocalDiskStore(store_dir)
            files = FilesMaintenance(engine, store=store, installation=store.installation())
            restored = RestoredObjects()
            keys = DrillFileKeys(engine, LocalFileMasterKey(key_dir))
            try:
                await keys.ensure_drill_copy()
                report = await files.restore_objects(
                    BackupTarget(uri=str(objects_dir)), restored=restored
                )
                verified = await files.verify_objects(keys.open)
            except (BackupObjectsInvalid, NotADrillCopy) as refused:
                refusal = str(refused)
            except ApiError as refused:
                refusal = f"the drill's object store refused a write ({refused.code})"
        finally:
            await engine.dispose()
            shutil.rmtree(store_dir, ignore_errors=True)
        removed = not store_dir.exists()
        if refusal is not None:
            raise MaintenanceError(refusal)
        return FilesChecked(
            restored=report.objects,
            missing=report.missing,
            unreferenced=restored.unreferenced,
            files_verified=verified.files,
            installation_verified=verified.installation,
            failures=verified.failures,
            store_removed=removed,
        )

    return check


#: How many of one check's failure lines reach the drill's own list before they are counted. The
#: whole set stays in the report; the command prints every line it is handed.
MAX_FAILURE_LINES = 20


def _workflows(report: dict[str, Any]) -> dict[str, Any]:
    """The workflow fragment of a report, as a mapping whatever was recorded."""
    fragment = report.get("workflows")
    return fragment if isinstance(fragment, dict) else {}


def _private_dir(prefix: str) -> Path:
    """A directory of this run's own: ``0700``, empty, new."""
    path = Path(tempfile.mkdtemp(prefix=prefix))
    path.chmod(stat.S_IRWXU)
    return path


def _key_dir() -> Path:
    """A directory of this run's own for the restored key files: ``0700``, empty, new."""
    return _private_dir("oaf-drill-keys-")


async def restore_drill(
    *,
    out: Path,
    conninfo: str,
    passphrase: SecretStr,
    take_backup: TakeBackup,
    restore_into: RestoreInto,
    reapply_state: ReapplyState,
    guard: Guard,
    open_keys: OpenKeys,
    check_files: CheckFiles,
    check_workflows: CheckWorkflows,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> DrillResult:
    """Run the drill. Returns when the restore held; raises ``DrillFailed`` naming each failure."""
    live = database_name(conninfo)
    if live.startswith(DRILL_PREFIX):
        raise MaintenanceError(f"the maintenance login is attached to {live!r}, a drill copy")
    try:
        out.mkdir(parents=True)
    except FileExistsError:
        raise MaintenanceError(
            f"{out} already exists. The drill writes its backup into a directory it creates; "
            f"name one that does not exist yet."
        ) from None

    started_at = clock()
    target = drill_name(started_at)
    record = Record.new("restore_drill", started_at, None, None)
    report: dict[str, Any] = record.report
    report["drill_database"] = target
    failures: list[str] = []
    await record.open(conninfo)
    result = "failed"
    outcome: DrillResult | None = None
    try:
        # Only copies an interrupted drill left: named in a drill record, its lock free, nobody
        # connected. A drill running beside this one keeps its copy.
        report["leftovers"] = await asyncio.to_thread(
            sweep_abandoned,
            conninfo,
            prefix=DRILL_PREFIX,
            pattern=DRILL_NAME,
            kind="restore_drill",
            report_key="drill_database",
            namespace=LOCK_NAMESPACE,
        )

        # The install, either side of the backup, so the tables that held still are known.
        before = await asyncio.to_thread(checksums, conninfo)
        taken = await take_backup(out / BACKUP_SUBDIR)
        after = await asyncio.to_thread(checksums, conninfo)
        report["backup"] = {"out": str(taken.out), "record_id": str(taken.record_id)}

        # The set must be whole before anything is restored from it.
        manifest = read_manifest(taken.out)
        sealed = sealed_files(taken.out)
        if manifest.get("sealed_key_count") != len(sealed):
            failures.append(
                f"the manifest states {manifest.get('sealed_key_count')!r} sealed master-key "
                f"backup(s) and {len(sealed)} are present in {KEYS_DIR}/"
            )
        try:
            listed: int | None = object_index_count(taken.out)
        except RestoreError as unreadable:
            listed = None
            failures.append(f"files: {unreadable}")
        if listed is not None and manifest.get("object_count") != listed:
            failures.append(
                f"the manifest states {manifest.get('object_count')!r} object(s) and the set's "
                f"index lists {listed}"
            )

        # The name is locked and recorded BEFORE the copy exists, so no other drill's sweep can
        # take it for a leftover while this one uses it.
        lock = await asyncio.to_thread(hold_lock, conninfo, LOCK_NAMESPACE, target)
        try:
            await record.progress(conninfo)
            await _restore_and_check(
                conninfo=conninfo,
                target=target,
                taken=taken,
                sealed=sealed,
                passphrase=passphrase,
                restore_into=restore_into,
                reapply_state=reapply_state,
                guard=guard,
                open_keys=open_keys,
                check_files=check_files,
                check_workflows=check_workflows,
                before=before,
                after=after,
                report=report,
                failures=failures,
            )
        finally:
            await asyncio.to_thread(lock.close)

        if report.get("drill_database_dropped") is False:
            failures.append(f"{target} could not be dropped; drop it by hand")
        if report.get("key_dir_removed") is False:
            failures.append(f"{report.get('key_dir')} could not be removed; remove it by hand")
        report["failures"] = failures
        if not failures:
            result = "ok"
            outcome = DrillResult(
                record_id=str(record.id),
                database=target,
                tables_compared=int(report.get("tables_compared", 0)),
                changed_during_backup=list(report.get("changed_during_backup", [])),
                keys_restored=int(report.get("keys_restored", 0)),
                files_verified=int(report.get("files_verified", 0)),
                workflow_tests_passed=int(_workflows(report).get("tests_passed", 0)),
                workflow_tests_not_run=int(_workflows(report).get("tests_not_run", 0)),
            )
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
        await record.close(conninfo, result, clock())

    if outcome is None:
        raise DrillFailed(failures, report)
    return outcome


async def _restore_and_check(
    *,
    conninfo: str,
    target: str,
    taken: BackupResult,
    sealed: list[Path],
    passphrase: SecretStr,
    restore_into: RestoreInto,
    reapply_state: ReapplyState,
    guard: Guard,
    open_keys: OpenKeys,
    check_files: CheckFiles,
    check_workflows: CheckWorkflows,
    before: dict[str, str],
    after: dict[str, str],
    report: dict[str, Any],
    failures: list[str],
) -> None:
    """Create, restore, check and **always** remove the copy and the key directory.

    The creation runs in a shielded worker that records whether it succeeded (``create_owned``),
    so a cancellation cannot separate the two; the ``finally`` drops the copy only when this run
    created it, and never a database whose name was already taken.
    """
    key_dir: Path | None = None
    owned = Ownership()
    try:
        await create_owned(conninfo, target, owned)
        target_conninfo = make_conninfo(conninfo, dbname=target)
        await restore_into(target_conninfo, taken.out / DUMP_NAME)
        await asyncio.to_thread(reapply_state, target_conninfo)

        findings = await asyncio.to_thread(guard, target_conninfo)
        report["guard_findings"] = findings
        failures += [f"guard: {f}" for f in findings]

        restored = await asyncio.to_thread(checksums, conninfo, target)
        row_failures, moved, compared = compare(before, after, restored)
        failures += row_failures
        report["tables_compared"] = compared
        report["changed_during_backup"] = moved

        key_dir = _key_dir()
        report["key_dir"] = str(key_dir)
        try:
            opened = await open_keys(
                target_conninfo, [p.read_bytes() for p in sealed], passphrase, key_dir
            )
        except MaintenanceError as refused:
            failures.append(f"keys: {refused}")
            opened = KeysOpened(restored=0, active_key_file_ok=False)
        report["keys_restored"] = opened.restored
        report["active_key_file_ok"] = opened.active_key_file_ok
        if not opened.active_key_file_ok:
            failures.append("keys: the restored copy's active master key has no key file")

        # Every file back and decrypted -- under the keys just restored, so this comes after them.
        try:
            checked = await check_files(target_conninfo, taken.out / OBJECTS_DIR, key_dir)
        except MaintenanceError as refused:
            failures.append(f"files: {refused}")
        else:
            report["objects_restored"] = checked.restored
            report["objects_missing"] = checked.missing
            report["objects_unreferenced"] = checked.unreferenced
            report["files_verified"] = checked.files_verified
            report["installation_objects_verified"] = checked.installation_verified
            report["files_store_removed"] = checked.store_removed
            if checked.missing:
                failures.append(
                    f"files: {checked.missing} object(s) the restored rows name did not come back "
                    f"whole from the set"
                )
            failures += [f"files: {f}" for f in checked.failures[:20]]
            if len(checked.failures) > 20:
                failures.append(f"files: {len(checked.failures) - 20} more failure(s)")
            if not checked.store_removed:
                failures.append("files: the drill's object store could not be removed")

        # Every published workflow still runs on what came back (design 6.15).
        try:
            workflows = await check_workflows(target_conninfo)
        except MaintenanceError as refused:
            report["workflows"] = {"ran": False, "error": str(refused)}
            failures.append(f"workflows: {refused}")
        else:
            report["workflows"] = workflows.report
            failures += [f"workflows: {line}" for line in workflows.failures[:MAX_FAILURE_LINES]]
            if len(workflows.failures) > MAX_FAILURE_LINES:
                left = len(workflows.failures) - MAX_FAILURE_LINES
                failures.append(f"workflows: {left} more failure(s)")
    finally:
        # Always, and checked: a drill that leaves a copy of the install's data behind on the
        # server has made a second, unmanaged copy of every tenant's rows.
        if key_dir is not None:
            shutil.rmtree(key_dir, ignore_errors=True)
            report["key_dir_removed"] = not key_dir.exists()
        # Only a copy this run created. A name that was already taken (a collision) is somebody
        # else's database; a creation whose answer was lost is left to the next drill's sweep,
        # which finds it by the name this run recorded and locked before creating it.
        if owned.created:
            try:
                await asyncio.to_thread(drop_database, conninfo, target, prefix=DRILL_PREFIX)
                report["drill_database_dropped"] = not await asyncio.to_thread(
                    database_exists, conninfo, target
                )
            except MaintenanceError as left:
                report["drill_database_dropped"] = False
                report["drop_failure"] = str(left)
