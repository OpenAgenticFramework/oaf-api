# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The object half of a backup set (oaf-api#34): what goes out, what comes back, what is checked.

Real Postgres, M3's real vault for the file keys, the local-disk adapter, and M18's own
``FilesMaintenance`` on the maintenance login -- the pieces ``oaf-admin backup``, ``restore`` and
``restore-drill`` drive. ``pg_dump`` is not on the hosts that run this suite (the reason
``tests/m17/test_upgrade_check_db.py`` gives), so the one test that runs ``backup`` itself
replaces only the child process that writes the dump; the snapshot it would have been handed is
still exported and still used for the objects.

Every refusal is paired with the same step admitted, so a test cannot pass because nothing works.
"""

import hashlib
import json
import shutil
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
import pytest
from oaf_kernel.contracts.m18_files import PURGE_GRACE, BackupTarget, OwnerRef
from oaf_kernel.db import maintenance_transaction
from oaf_kernel.testing.m18_files import TENANT_A, TENANT_B
from psycopg import sql
from psycopg.conninfo import make_conninfo
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m03_vault.drill import DrillFileKeys, NotADrillCopy
from oaf_api.m17_setup.commands import backup as backup_mod
from oaf_api.m17_setup.commands.backup import (
    MANIFEST_NAME,
    OBJECTS_DIR,
    WindowExceedsGrace,
    backup,
)
from oaf_api.m18_files.backup import (
    INDEX_NAME,
    BackupObjectsInvalid,
    ObjectsMissing,
    RestoredObjects,
)
from oaf_api.m18_files.purge import FilesMaintenance
from oaf_api.m18_files.store_local import LocalDiskStore
from tests.dbsupport import Install, admin, url_for
from tests.m03.harness import _admin_identity
from tests.m18.harness import RealFilesHarness

BODY_A = b"tenant A's planted file: the restore must bring back these exact bytes"
BODY_B = b"tenant B's planted file, a different length on purpose"
#: Three full segments and a bit: a stream whose segment boundaries matter (``crypto.py``).
BODY_BIG = bytes(range(256)) * (3 * 256 + 1)


@pytest.fixture
async def harness(install: Install, fresh_db: str, tmp_path: Path) -> AsyncIterator[Any]:
    root = tmp_path / "live"
    root.mkdir()
    h = RealFilesHarness(install, fresh_db, root, "local")
    await h.start()
    try:
        yield h
    finally:
        await h.close()


def _maintenance(h: RealFilesHarness, root: Path | None = None) -> FilesMaintenance:
    """M18's maintenance over ``root`` (the live store by default), on ``oaf_maint``."""
    store = LocalDiskStore(root or h.disk_root)
    return FilesMaintenance(h.maint, store=store, installation=store.installation())


async def _owner(h: RealFilesHarness, tenant: str) -> OwnerRef:
    return OwnerRef(kind="run", id=await h.run(tenant))


async def _seed(h: RealFilesHarness) -> dict[str, tuple[str, bytes]]:
    """Three stored files over two tenants: ``{file id: (tenant label, plaintext)}``."""
    out: dict[str, tuple[str, bytes]] = {}
    for tenant, body in ((TENANT_A, BODY_A), (TENANT_B, BODY_B), (TENANT_A, BODY_BIG)):
        meta = await h.store(tenant, await _owner(h, tenant), body)
        out[meta.id] = (tenant, body)
    return out


def _index(objects: Path) -> list[dict[str, Any]]:
    return json.loads((objects / INDEX_NAME).read_text())  # type: ignore[no-any-return]


def _write_index(objects: Path, entries: list[dict[str, Any]]) -> None:
    (objects / INDEX_NAME).write_text(json.dumps(entries))


def _set_bytes(path: Path) -> bytes:
    """Every byte under ``path``, file after file: what a reader of the set could see."""
    return b"".join(p.read_bytes() for p in sorted(path.rglob("*")) if p.is_file())


async def _data_keys(h: RealFilesHarness, seeded: dict[str, tuple[str, bytes]]) -> list[bytes]:
    keys = []
    for file_id, (tenant, _) in seeded.items():
        ctx = await h._issuer(tenant)
        keys.append((await h.vault.real.unwrap_file_key(ctx, file_id)).key.get_secret_value())
    return keys


# --- what goes out -------------------------------------------------------------------------------


async def test_backup_carries_every_stored_object_still_sealed_and_no_plaintext_or_key(
    harness: RealFilesHarness, tmp_path: Path
) -> None:
    """ADR 0016: nothing in the set opens without the master key's sealed backup. Every object is
    there, byte for byte as the store holds it; no plaintext, no plaintext digest and no data key
    (raw or hex) appears anywhere under the set's object directory. The control for "absent" is
    that the same scan finds the sealed bytes it must find."""
    seeded = await _seed(harness)
    out = tmp_path / "set-objects"
    report = await _maintenance(harness).backup_objects(BackupTarget(uri=str(out)))

    assert report.objects == len(seeded) == len(_index(out))
    live = {p.relative_to(harness.disk_root).as_posix(): p.read_bytes() for p in
            harness.disk_root.rglob("*") if p.is_file() and not p.is_symlink()}  # fmt: skip
    for entry in _index(out):
        body = (out / entry["key"]).read_bytes()
        assert body == live[entry["key"]], "a set object is not the store's sealed bytes"
        assert entry["sha256"] == hashlib.sha256(body).hexdigest()
    everything = _set_bytes(out)
    assert live[_index(out)[0]["key"]] in everything  # the instrument sees what is there
    for _, body in seeded.values():
        assert body[:32] not in everything, "plaintext in the set"
        assert hashlib.sha256(body).hexdigest().encode() not in everything
    for key in await _data_keys(harness, seeded):
        assert key not in everything and key.hex().encode() not in everything, "a key in the set"


async def test_backup_copies_exactly_the_objects_the_dumps_snapshot_references(
    harness: RealFilesHarness, fresh_db: str, tmp_path: Path
) -> None:
    """The set is the dump's, not the store's. With a snapshot exported before a second file is
    stored and the first is deleted, the copy taken **in that snapshot** holds the first (its
    bytes are kept for the grace) and not the second -- exactly what a dump in that snapshot
    names. The control: the same copy outside the snapshot holds the second and not the first."""
    first = await harness.store(TENANT_A, await _owner(harness, TENANT_A), BODY_A)
    with psycopg.connect(url_for(*_admin_identity(), fresh_db)) as held:
        held.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        row = held.execute("SELECT pg_export_snapshot()").fetchone()
        assert row is not None
        snapshot = str(row[0])
        second = await harness.store(TENANT_B, await _owner(harness, TENANT_B), BODY_B)
        await harness.delete(first.id, tenant=TENANT_A)
        in_snapshot = tmp_path / "in-snapshot"
        await _maintenance(harness).backup_objects(
            BackupTarget(uri=str(in_snapshot)), snapshot=snapshot
        )
    now = tmp_path / "now"
    await _maintenance(harness).backup_objects(BackupTarget(uri=str(now)))

    def files_in(objects: Path) -> set[str]:
        return {e["key"].rsplit("/", 1)[-1] for e in _index(objects)}

    assert files_in(in_snapshot) == {first.id}
    assert files_in(now) == {second.id}


async def test_backup_refuses_a_snapshot_id_that_is_not_one(harness: RealFilesHarness) -> None:
    """The id is inlined into ``SET TRANSACTION SNAPSHOT``, which takes no parameter."""
    with pytest.raises(BackupObjectsInvalid):
        await _maintenance(harness).backup_objects(
            BackupTarget(uri="/nonexistent"), snapshot="x'; DROP TABLE y; --"
        )


async def test_backup_refuses_when_a_referenced_object_cannot_be_copied_whole(
    harness: RealFilesHarness, tmp_path: Path
) -> None:
    """A set that silently lacks an object is found out the day someone needs that file. Both
    shapes -- the object gone, the object truncated -- refuse with a count; the control is the
    copy of the whole store succeeding first."""
    seeded = await _seed(harness)
    await _maintenance(harness).backup_objects(BackupTarget(uri=str(tmp_path / "whole")))
    objects = sorted(p for p in harness.disk_root.rglob("fil_*") if p.is_file())
    assert len(objects) == len(seeded)
    objects[0].unlink()
    data = objects[1].read_bytes()
    objects[1].write_bytes(data[:-1])
    with pytest.raises(ObjectsMissing) as refused:
        await _maintenance(harness).backup_objects(BackupTarget(uri=str(tmp_path / "short")))
    assert (refused.value.missing, refused.value.total) == (2, len(seeded))


# --- the window: M17's backup, end to end but for the child that writes the dump --------------


class _Vault:
    async def sealed_backups_for_backup_command(self) -> list[bytes]:
        return [b"a sealed master-key backup"]


def _clock(*times: datetime) -> Callable[[], datetime]:
    it = iter(times)
    return lambda: next(it)


@pytest.mark.parametrize("window", [PURGE_GRACE, PURGE_GRACE - timedelta(seconds=1)])
async def test_backup_fails_when_window_exceeds_grace(
    harness: RealFilesHarness,
    fresh_db: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    window: timedelta,
) -> None:
    """A backup whose window reaches M18's purge grace exits non-zero and says why: its record is
    closed ``failed`` with the window and the grace, and it writes no manifest, so ``restore``
    refuses what it left. One second under the grace is the control: the same run succeeds,
    with the objects in the manifest. Both runs hand ``pg_dump`` the snapshot they exported."""
    await _seed(harness)
    snapshots: list[str | None] = []

    async def dump(conninfo: str, target: Path, snapshot: str | None = None) -> None:
        snapshots.append(snapshot)
        target.write_bytes(b"PGDMP stand-in")

    monkeypatch.setattr(backup_mod, "_pg_dump", dump)
    start = datetime(2026, 11, 16, 3, 0, tzinfo=UTC)
    out = tmp_path / "set"
    conninfo = make_conninfo(harness.maint_url(), options="-c role=oaf_maint")
    run = backup(
        out=out,
        conninfo=conninfo,
        vault=_Vault(),  # type: ignore[arg-type]
        files=_maintenance(harness),
        clock=_clock(start, start + window),
    )
    with admin(fresh_db) as c:
        before = c.execute("SELECT count(*) FROM m17_setup.maintenance_records").fetchone()
    if window >= PURGE_GRACE:
        with pytest.raises(WindowExceedsGrace, match="purge grace"):
            await run
        assert not (out / MANIFEST_NAME).exists(), "a refused set was left looking whole"
        want = ("failed", "window_exceeds_grace")
    else:
        result = await run
        assert result.object_count == 3
        assert json.loads((out / MANIFEST_NAME).read_text())["object_count"] == 3
        want = ("ok", None)
    with admin(fresh_db) as c:
        rows = c.execute(
            "SELECT result, report FROM m17_setup.maintenance_records WHERE kind = 'backup'"
        ).fetchall()
    assert before is not None and len(rows) == before[0] + 1
    [(result_, report)] = rows
    assert (result_, report.get("failure")) == want
    assert report["window_seconds"] == int(window.total_seconds())
    assert report["grace_seconds"] == int(PURGE_GRACE.total_seconds())
    assert len(snapshots) == 1 and snapshots[0], "pg_dump was not handed the exported snapshot"


def _at_revision(database: str, revision: str, *dropped: str) -> None:
    """``database``'s M18 recorded at ``revision`` with ``dropped`` tables gone: as a release that
    stopped there left it (a phase 1 install: the tombstones, and neither table)."""
    with admin(database) as c:
        c.execute("UPDATE m18_files.alembic_version SET version_num = %s", (revision,))
        for table in dropped:
            c.execute(sql.SQL("DROP TABLE {} CASCADE").format(sql.Identifier("m18_files", table)))


async def test_backup_before_m18_lands_carries_no_object(
    harness: RealFilesHarness, fresh_db: str, tmp_path: Path
) -> None:
    """oaf-api#408: a phase 1 install's M18 is at its tombstones and has neither table, and the
    pre-upgrade backup of it (``upgrade-check`` on the previous release) must not stop on that:
    there is no object to copy, and the set says so. Read in the dump's snapshot, as M17 does."""
    _at_revision(fresh_db, "0002_purge_for_refuses_self", "files", "installation_objects")
    out = tmp_path / "set-objects"
    async with maintenance_transaction(harness.maint) as conn:
        await conn.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"))
        snapshot = str((await conn.execute(text("SELECT pg_export_snapshot()"))).scalar_one())
        report = await _maintenance(harness).backup_objects(
            BackupTarget(uri=str(out)), snapshot=snapshot
        )
    assert report.objects == 0
    assert _index(out) == []


@pytest.mark.parametrize(
    ("revision", "dropped"),
    [
        # Past the landing, a missing table is a broken database, not an early one.
        ("0003_files", ("files",)),
        ("0003_files", ("files", "installation_objects")),
        (None, ("installation_objects",)),
        (None, ("files",)),
        # A revision this build does not ship is a later release's: every table is owed.
        ("9999_a_later_release", ("installation_objects",)),
    ],
)
async def test_backup_still_fails_on_a_table_missing_at_a_revision_that_has_it(
    harness: RealFilesHarness,
    fresh_db: str,
    tmp_path: Path,
    revision: str | None,
    dropped: tuple[str, ...],
) -> None:
    """The control for the test above: the early database is told from the version table, never
    from a table being absent, so the same absence at a revision that creates the table still
    fails with undefined_table. ``None`` leaves this build's own head recorded."""
    with admin(fresh_db) as c:
        row = c.execute("SELECT version_num FROM m18_files.alembic_version").fetchone()
    assert row is not None
    _at_revision(fresh_db, revision or row[0], *dropped)
    with pytest.raises(DBAPIError) as caught:
        await _maintenance(harness).backup_objects(BackupTarget(uri=str(tmp_path / "set")))
    assert getattr(caught.value.orig, "sqlstate", None) == "42P01"


async def test_backup_at_the_files_landing_reads_files_and_not_installation_objects(
    harness: RealFilesHarness, fresh_db: str, tmp_path: Path
) -> None:
    """Between the two landings (``0003_files``, before ``0004_retention_and_purge``) the files
    are read and the table that does not exist yet is not: every stored file is in the set."""
    seeded = await _seed(harness)
    _at_revision(fresh_db, "0003_files", "installation_objects")
    out = tmp_path / "set-objects"
    report = await _maintenance(harness).backup_objects(BackupTarget(uri=str(out)))
    assert report.objects == len(seeded) == len(_index(out))


# --- what comes back ----------------------------------------------------------------------------


async def _backed_up(h: RealFilesHarness, tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    seeded = await _seed(h)
    out = tmp_path / "set" / OBJECTS_DIR
    out.parent.mkdir()
    await _maintenance(h).backup_objects(BackupTarget(uri=str(out)))
    return out, seeded


async def _restore(h: RealFilesHarness, source: Path, target: Path) -> RestoredObjects:
    target.mkdir(mode=0o700, exist_ok=True)
    restored = RestoredObjects()
    await _maintenance(h, target).restore_objects(BackupTarget(uri=str(source)), restored=restored)
    return restored


def _opener(h: RealFilesHarness) -> Callable[[str, str], Any]:
    """The live vault's own unwrap, for reading back a store restored against the live rows."""

    async def open_key(tenant_id: str, file_id: str) -> bytes:
        label = h._label(tenant_id)
        ctx = await h._issuer(label)
        return (await h.vault.real.unwrap_file_key(ctx, file_id)).key.get_secret_value()

    return open_key


async def test_restore_brings_back_every_file_and_each_decrypts(
    harness: RealFilesHarness, tmp_path: Path
) -> None:
    """Done-when, second box: every file comes back into an empty store at the key its row
    builds, and each decrypts to the bytes that were stored -- read through ``PostgresFiles``
    itself, pointed at the restored store."""
    source, seeded = await _backed_up(harness, tmp_path)
    target = tmp_path / "restored"
    restored = await _restore(harness, source, target)

    assert (restored.report.objects, restored.report.missing) == (len(seeded), 0)
    assert restored.unreferenced == 0
    verified = await _maintenance(harness, target).verify_objects(_opener(harness))
    assert verified.failures == () and verified.files == len(seeded)
    harness.files._store = LocalDiskStore(target)  # the API process, on the restored store
    for file_id, (tenant, body) in seeded.items():
        assert await harness.read(file_id, tenant=tenant) == body


async def test_restore_cannot_place_one_tenants_object_under_another(
    harness: RealFilesHarness, tmp_path: Path
) -> None:
    """A set whose tenant A object has been moved under tenant B's prefix -- same salt, same file
    id, index rewritten to match -- does not put it there: the restore writes only at the key a
    restored row builds, and no row of B names that key. A's row is ``missing``, the moved entry
    is counted as naming no row, and nothing at all lands under B's prefix for it."""
    source, seeded = await _backed_up(harness, tmp_path)
    tenant_a = await harness.tenant(TENANT_A)
    tenant_b = await harness.tenant(TENANT_B)
    entries = _index(source)
    moved = next(e for e in entries if e["key"].startswith(f"tenants/{tenant_a}/"))
    new_key = moved["key"].replace(tenant_a, tenant_b, 1)
    (source / new_key).parent.mkdir(parents=True, exist_ok=True)
    shutil.move(source / moved["key"], source / new_key)
    moved["key"] = new_key
    _write_index(source, entries)

    target = tmp_path / "restored"
    restored = await _restore(harness, source, target)

    assert restored.report.missing == 1
    assert restored.unreferenced == 1
    assert not (target / new_key).exists()
    b_objects = {p.name for p in (target / "tenants" / tenant_b).rglob("fil_*")}
    b_ids = {fid for fid, (t, _) in seeded.items() if t == TENANT_B}
    assert b_objects == b_ids, "an object was placed under another tenant's prefix"


async def test_restore_refuses_an_object_that_does_not_match_the_index_or_its_row(
    harness: RealFilesHarness, tmp_path: Path
) -> None:
    """Altered in the set (index left alone): not restored, the row is ``missing``. Altered with
    the index rewritten to match but cut short: still refused, because it is not the size the
    row's plaintext seals to. The untouched third object comes back either way."""
    source, seeded = await _backed_up(harness, tmp_path)
    entries = _index(source)
    flipped, cut = entries[0], entries[1]
    body = bytearray((source / flipped["key"]).read_bytes())
    body[-1] ^= 1
    (source / flipped["key"]).write_bytes(bytes(body))
    short = (source / cut["key"]).read_bytes()[:-16]
    (source / cut["key"]).write_bytes(short)
    cut["size"], cut["sha256"] = len(short), hashlib.sha256(short).hexdigest()
    _write_index(source, entries)

    restored = await _restore(harness, source, tmp_path / "restored")
    assert (restored.report.objects, restored.report.missing) == (len(seeded) - 2, 2)


@pytest.mark.parametrize(
    "entry",
    [
        {"key": "../outside", "size": 1, "sha256": "0" * 64},
        {"key": "tenants/ten_x/../../etc", "size": 1, "sha256": "0" * 64},
        {"key": "installation/builtin_package/not-a-uuid", "size": 1, "sha256": "0" * 64},
        {"key": "tenants/" + "a" * 10, "size": "1", "sha256": "0" * 64},
    ],
    ids=["dotdot", "tenant-dotdot", "installation-shape", "no-object-key"],
)
async def test_restore_refuses_an_index_entry_that_no_row_could_have_written(
    harness: RealFilesHarness, tmp_path: Path, entry: dict[str, Any]
) -> None:
    """The index's keys are checked against the two shapes a row builds before anything is read;
    one that is not refuses the whole set. The control is every other restore test here."""
    source, _ = await _backed_up(harness, tmp_path)
    _write_index(source, [*_index(source), entry])
    with pytest.raises(BackupObjectsInvalid):
        await _restore(harness, source, tmp_path / "restored")
    assert not any((tmp_path / "restored").rglob("fil_*"))


async def test_a_failed_restore_takes_back_out_every_object_it_wrote(
    harness: RealFilesHarness, tmp_path: Path
) -> None:
    """What M17's restore calls when a later step fails: the store is empty again."""
    source, seeded = await _backed_up(harness, tmp_path)
    target = tmp_path / "restored"
    restored = await _restore(harness, source, target)
    maintenance = _maintenance(harness, target)
    assert await maintenance.store_object_count() == len(seeded)
    assert await maintenance.undo_restored(restored) == 0
    assert await maintenance.store_object_count() == 0


async def test_restore_never_replaces_an_object_already_at_a_key_and_undo_leaves_it(
    harness: RealFilesHarness, tmp_path: Path
) -> None:
    """Review round 1 on oaf-api#400: the store's emptiness is checked before the writes, so
    another writer -- a second install pointed at the same ``OAF_FILES_DIR`` -- could put an object
    at a restored row's key in between. The restore must not overwrite it, and its undo must not
    delete it. The row counts as not restored (``occupied``); the other rows come back; the undo
    removes exactly those and leaves the foreign bytes as they were."""
    source, seeded = await _backed_up(harness, tmp_path)
    target = tmp_path / "restored"
    target.mkdir(mode=0o700)
    taken = _index(source)[0]["key"]
    (target / taken).parent.mkdir(parents=True)
    (target / taken).write_bytes(b"another install's object")

    restored = await _restore(harness, source, target)

    assert (restored.report.objects, restored.report.missing, restored.occupied) == (
        len(seeded) - 1, 1, 1,
    )  # fmt: skip
    assert (target / taken).read_bytes() == b"another install's object"
    maintenance = _maintenance(harness, target)
    assert await maintenance.undo_restored(restored) == 0
    assert await maintenance.store_object_count() == 1
    assert (target / taken).read_bytes() == b"another install's object"


async def test_undo_leaves_an_object_replaced_since_the_restore_created_it(
    harness: RealFilesHarness, tmp_path: Path
) -> None:
    """An object this restore created and somebody else replaced afterwards is no longer this
    restore's: the undo removes the rest and leaves that one."""
    source, seeded = await _backed_up(harness, tmp_path)
    target = tmp_path / "restored"
    restored = await _restore(harness, source, target)
    replaced = target / _index(source)[1]["key"]
    replaced.unlink()
    replaced.write_bytes(b"written after the restore by another writer")

    assert await _maintenance(harness, target).undo_restored(restored) == 0
    left = [p for p in target.rglob("fil_*") if p.is_file()]
    assert left == [replaced]
    assert replaced.read_bytes() == b"written after the restore by another writer"


# --- the drill's key path ------------------------------------------------------------------------


async def test_drill_file_keys_refuse_a_database_that_is_not_a_drill_copy(
    harness: RealFilesHarness,
) -> None:
    """Opening file keys across the wall is for a drill's throwaway copy only. On the live
    database it refuses before reading a row; ``test_restore_drill_every_file_restores_and_
    decrypts_db`` (``tests/m17``) is the control, opening every key on a drill copy."""
    seeded = await _seed(harness)
    file_id, (tenant, _) = next(iter(seeded.items()))
    keys = DrillFileKeys(harness.maint, harness.vault.master)
    with pytest.raises(NotADrillCopy):
        await keys.open(await harness.tenant(tenant), file_id)
