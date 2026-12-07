# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``upgrade``, ``rollback`` and ``restore-drill`` against a real Postgres (oaf-api#136).

Everything here is real -- the commands' own SQL as ``oaf_maint``, its ``maintenance_records``
rows, ``CREATE DATABASE``, the name swap, the database-level state, the guard, M3's own key
restore and ``vault_health`` -- except two seams, each named:

* **the dump and its restore.** ``pg_dump`` and ``pg_restore`` are not on the hosts that run this
  suite (the reason ``tests/m17/test_upgrade_check_db.py`` gives), and they are ``backup``'s and
  ``restore``'s own code from oaf-api#134. So the backup seam takes a **point-in-time copy** of the
  live database (``CREATE DATABASE … TEMPLATE``, as the cluster administrator) and writes a set
  whose dump names it, and the restore seam fills the command's target from that copy. What these
  tests are about -- which database is restored, when, what is reapplied to it, what is checked,
  what is swapped, and what is never touched -- is all the commands' own;
* **the install's services.** A recorder stands in for ``docker compose``: it notes each stop and
  start, with the compose files it was given, in the order the command made them.

**A copy carries no database-level state, which is what makes the reapply test honest.** A
``TEMPLATE`` copy, like a dump, does not carry ``CONNECT`` grants or the ``PUBLIC`` revocation
(they belong to the database, not to its contents), so a rollback that skipped the reapply leaves
the logins unable to connect -- asserted directly, not inferred.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import uuid
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m18_files import BackupTarget, OwnerRef
from oaf_kernel.db import create_engine
from psycopg import sql
from pydantic import SecretStr
from sqlalchemy.pool import NullPool

from oaf_api.db.login import login_engine
from oaf_api.m03_vault.lifecycle import MasterKeys, seal_backup
from oaf_api.m03_vault.master import LocalFileMasterKey
from oaf_api.m17_setup.commands.backup import (
    BACKUP_FORMAT,
    DUMP_NAME,
    KEYS_DIR,
    MANIFEST_NAME,
    OBJECTS_DIR,
    BackupResult,
)
from oaf_api.m17_setup.commands.drill import (
    DRILL_NAME,
    DRILL_PREFIX,
    DrillFailed,
    drill_name,
    files_checker,
    m3_keys_opener,
    restore_drill,
)
from oaf_api.m17_setup.commands.drill import LOCK_NAMESPACE as DRILL_LOCK
from oaf_api.m17_setup.commands.maintenance import (
    MaintenanceError,
    checksums,
    create_database,
    database_name,
    hold_lock,
    sweep_abandoned,
)
from oaf_api.m17_setup.commands.restore import _reapply_database_state, _run_guard
from oaf_api.m17_setup.commands.rollback import RESTORE_PREFIX, RollbackRefused, rollback
from oaf_api.m17_setup.commands.upgrade_run import UpgradeRefused, upgrade
from oaf_api.m17_setup.commands.workflow_checks import WorkflowsChecked
from oaf_api.m18_files.backup import INDEX_NAME
from oaf_api.m18_files.purge import FilesMaintenance
from oaf_api.m18_files.store_local import LocalDiskStore
from tests.dbsupport import Install, admin, url_for
from tests.m03.harness import RealVaultHarness
from tests.m18.harness import RealFilesHarness

MAINT = "oaf_maint"
PASSPHRASE = SecretStr("correct horse battery staple")
SNAPSHOT_PREFIX = "t5snap_"
DIGEST = "sha256:" + "c" * 64


def _maint_password(install: Install) -> str:
    """Bootstrap prints the maintenance password once, as its last line, and writes it nowhere."""
    install.ensure()
    lines = [ln for ln in install.operator_output.splitlines() if ln.strip()]
    return lines[-1].strip()


@pytest.fixture
def maint_conninfo(install: Install, fresh_db: str) -> str:
    return url_for(MAINT, _maint_password(install), fresh_db)


@pytest.fixture(autouse=True)
def nothing_left(fresh_db: str) -> Iterator[None]:
    """Every database these tests make, dropped after, whatever happened."""
    yield
    with admin() as c:
        rows = c.execute(
            "SELECT datname FROM pg_database WHERE datname LIKE %s OR datname LIKE %s"
            " OR datname LIKE %s OR datname LIKE %s",
            (
                f"{SNAPSHOT_PREFIX}%",
                RESTORE_PREFIX.replace("_", r"\_") + "%",
                DRILL_PREFIX.replace("_", r"\_") + "%",
                f"{fresh_db}\\_replaced\\_%",
            ),
        ).fetchall()
        for (name,) in rows:
            c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


# --- the seams ----------------------------------------------------------------------------------


class Snapshots:
    """The backup and restore seams: a point-in-time copy stands in for the dump.

    The object half is ``backup``'s own (M18's ``backup_objects``) when ``objects`` names the
    live store's root and ``maint`` the live database's ``oaf_maint``; otherwise an empty one."""

    def __init__(
        self,
        live: str,
        sealed: Sequence[bytes] = (),
        *,
        objects: Path | None = None,
        maint: str | None = None,
    ) -> None:
        self.live = live
        self.sealed = list(sealed)
        self.objects = objects
        self.maint = maint
        #: Run on the set's object directory after it is written: how a test plants a set whose
        #: objects were altered, removed or moved after the backup.
        self.after_backup: Callable[[Path], None] | None = None
        self.taken: list[Path] = []
        self.restored_into: list[str] = []
        #: Run against the restored copy as the administrator, after it is filled: how a control
        #: plants "the set did not carry this".
        self.after_restore: str | None = None

    async def take(self, out: Path) -> BackupResult:
        name = f"{SNAPSHOT_PREFIX}{uuid.uuid4().hex[:12]}"
        with admin() as c:
            c.execute(
                sql.SQL("CREATE DATABASE {} TEMPLATE {}").format(
                    sql.Identifier(name), sql.Identifier(self.live)
                )
            )
        out.mkdir(parents=True)
        (out / KEYS_DIR).mkdir()
        for index, blob in enumerate(self.sealed):
            (out / KEYS_DIR / f"{index:03d}.sealed").write_bytes(blob)
        (out / DUMP_NAME).write_text(name)
        objects = 0
        if self.objects is not None:
            assert self.maint is not None
            engine = login_engine(self.maint, poolclass=NullPool)
            try:
                store = LocalDiskStore(self.objects)
                files = FilesMaintenance(engine, store=store, installation=store.installation())
                objects = (
                    await files.backup_objects(BackupTarget(uri=str(out / OBJECTS_DIR)))
                ).objects
            finally:
                await engine.dispose()
        else:
            (out / OBJECTS_DIR).mkdir()
            (out / OBJECTS_DIR / INDEX_NAME).write_text("[]\n")
        if self.after_backup is not None:
            self.after_backup(out / OBJECTS_DIR)
        now = datetime.now(UTC)
        (out / MANIFEST_NAME).write_text(
            json.dumps(
                {
                    "format": BACKUP_FORMAT,
                    "sealed_key_count": len(self.sealed),
                    "objects": OBJECTS_DIR,
                    "object_count": objects,
                }
            )
        )
        self.taken.append(out)
        return BackupResult(
            out=out, record_id=uuid.uuid4(), sealed_key_count=len(self.sealed),
            started_at=now, finished_at=now, object_count=objects,
        )  # fmt: skip

    async def restore(self, target_conninfo: str, dump: Path) -> None:
        target = database_name(target_conninfo)
        source = dump.read_text().strip()
        with admin() as c:
            # The command made the target, as itself; the copy replaces it, owned the same way.
            c.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(target)))
            c.execute(
                sql.SQL("CREATE DATABASE {} TEMPLATE {} OWNER {}").format(
                    sql.Identifier(target), sql.Identifier(source), sql.Identifier(MAINT)
                )
            )
        if self.after_restore:
            with admin(target) as c:
                c.execute(self.after_restore)
        self.restored_into.append(target)


class RecordedServices:
    """``docker compose`` stopped and started, recorded in order."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, list[str]]] = []

    async def stop(self, files: Sequence[Path]) -> list[str]:
        self.calls.append(("stop", [str(f) for f in files]))
        return ["api", "ui"]

    async def start(self, files: Sequence[Path]) -> None:
        self.calls.append(("start", [str(f) for f in files]))

    async def wait_ready(self, files: Sequence[Path]) -> None:
        self.calls.append(("ready", [str(f) for f in files]))

    async def database_services(self, files: Sequence[Path]) -> list[str]:
        return ["postgres"]

    async def images(self, files: Sequence[Path]) -> dict[str, str]:
        return {"api": f"ghcr.io/x/oaf-api@sha256:{'e' * 64}", "postgres": "postgres:16"}

    async def image_id(self, ref: str) -> str | None:
        return DIGEST if "oaf-api@" in ref else None

    async def token_hashes(self, files: Sequence[Path]) -> dict[str, str]:
        return {}  # a release that adds no service token (oaf-api#439 has its own tests)

    async def expected_tokens(self, files: Sequence[Path]) -> set[str]:
        return set()


async def _discard(_entry: AuditEntry) -> None:
    return None


async def _no_keys(blobs: list[bytes], _passphrase: SecretStr) -> int:
    return len(blobs)


def _compose(tmp_path: Path, name: str) -> Path:
    path = tmp_path / f"{name}.yaml"
    path.write_text(f"# {name}\n")
    return path.resolve()


def _record_check(
    database: str, to_version: str, result: str, finished: datetime, digest: str | None = DIGEST
) -> None:
    with admin(database) as c:
        c.execute(
            "INSERT INTO m17_setup.maintenance_records"
            " (id, kind, to_version, started_at, finished_at, result, report)"
            " VALUES (%s, 'upgrade_check', %s, %s, %s, %s, %s::jsonb)",
            (
                uuid.uuid4(),
                to_version,
                finished - timedelta(minutes=5),
                finished,
                result,
                json.dumps({} if digest is None else {"image": {"id": digest}}),
            ),
        )


def _records(database: str, kind: str) -> list[dict[str, Any]]:
    with admin(database) as c:
        rows = c.execute(
            "SELECT result, report, finished_at FROM m17_setup.maintenance_records"
            " WHERE kind = %s ORDER BY started_at",
            (kind,),
        ).fetchall()
    return [{"result": r[0], "report": r[1], "finished_at": r[2]} for r in rows]


def _plant(database: str, statement: str) -> None:
    with admin(database) as c:
        c.execute(statement)


def _exists(name: str) -> bool:
    with admin() as c:
        return (
            c.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone()
            is not None
        )


async def _upgrade(
    maint_conninfo: str, tmp_path: Path, snaps: Snapshots, services: RecordedServices
) -> Path:
    await upgrade(
        to_version="next-good",
        out=tmp_path / "upgrade",
        conninfo=maint_conninfo,
        compose_files=[_compose(tmp_path, "current")],
        to_compose_files=[_compose(tmp_path, "next")],
        services=services,
        take_backup=snaps.take,
        from_version="0.2.0",
    )
    return tmp_path / "upgrade"


# --- upgrade --------------------------------------------------------------------------------------


async def test_upgrade_refused_after_failed_check_db(
    maint_conninfo: str, fresh_db: str, tmp_path: Path
) -> None:
    """oaf-api#19: after a failed check against ``broken-migration`` the upgrade does not start.

    "The version is unchanged" is measured as what an upgrade would have changed: no service
    stopped or started, no backup taken, no output directory made, no ``upgrade`` row.
    """
    now = datetime.now(UTC)
    _record_check(fresh_db, "broken-migration", "ok", now - timedelta(hours=2))
    _record_check(fresh_db, "broken-migration", "failed", now - timedelta(hours=1))
    services = RecordedServices()
    snaps = Snapshots(fresh_db)
    with pytest.raises(UpgradeRefused) as refused:
        await upgrade(
            to_version="broken-migration",
            out=tmp_path / "upgrade",
            conninfo=maint_conninfo,
            compose_files=[_compose(tmp_path, "current")],
            to_compose_files=[_compose(tmp_path, "broken")],
            services=services,
            take_backup=snaps.take,
        )
    assert refused.value.code == "upgrade.dry_run_failed"
    assert "failed" in refused.value.detail
    assert services.calls == [] and snaps.taken == []
    assert not (tmp_path / "upgrade").exists()
    assert _records(fresh_db, "upgrade") == []


@pytest.mark.parametrize(
    ("result", "age", "why"),
    [
        (None, None, "no upgrade-check"),
        ("ok", timedelta(hours=25), "more than 24 hours"),
        ("no-digest", timedelta(minutes=1), "recorded no image id"),
    ],
)
async def test_upgrade_refused_without_a_recent_passing_check_db(
    maint_conninfo: str,
    fresh_db: str,
    tmp_path: Path,
    result: str | None,
    age: timedelta | None,
    why: str,
) -> None:
    if result == "no-digest" and age is not None:
        _record_check(fresh_db, "next-good", "ok", datetime.now(UTC) - age, digest=None)
    elif result is not None and age is not None:
        _record_check(fresh_db, "next-good", result, datetime.now(UTC) - age)
    # A pass for a DIFFERENT target is not a pass for this one.
    _record_check(fresh_db, "other", "ok", datetime.now(UTC))
    services = RecordedServices()
    with pytest.raises(UpgradeRefused, match="upgrade.dry_run_failed") as refused:
        await _upgrade(maint_conninfo, tmp_path, Snapshots(fresh_db), services)
    assert why in refused.value.detail
    assert services.calls == []


async def test_upgrade_takes_backup_before_migrating_db(
    maint_conninfo: str, fresh_db: str, tmp_path: Path
) -> None:
    """Stop, then the backup, then the new release -- whose migrate step runs on start.

    The backup must hold the database **as it was before** the new release touched it: the copy is
    compared with the live database at the moment the services stopped.
    """
    _record_check(fresh_db, "next-good", "ok", datetime.now(UTC) - timedelta(minutes=10))
    services = RecordedServices()
    order: list[str] = []
    snaps = Snapshots(fresh_db)

    async def take(out: Path) -> BackupResult:
        order.append(f"backup after {[c[0] for c in services.calls]}")
        return await snaps.take(out)

    current, nxt = _compose(tmp_path, "current"), _compose(tmp_path, "next")
    result = await upgrade(
        to_version="next-good",
        out=tmp_path / "upgrade",
        conninfo=maint_conninfo,
        compose_files=[current],
        to_compose_files=[nxt],
        services=services,
        take_backup=take,
        from_version="0.2.0",
    )
    assert order == ["backup after ['stop']"]
    assert services.calls == [
        ("stop", [str(current)]), ("start", [str(nxt)]), ("ready", [str(nxt)]),
    ]  # fmt: skip
    assert result.backup == tmp_path / "upgrade" / "backup"

    [row] = _records(fresh_db, "upgrade")
    assert row["result"] == "ok"
    assert row["report"]["steps"] == [
        "stopped", "backed_up", "started_target", "tokens_registered", "target_ready",
    ]  # fmt: skip
    assert row["report"]["backup"]["out"] == str(result.backup.resolve())
    assert row["report"]["previous_compose"] == [str(current)]
    assert row["report"]["target_compose"] == [str(nxt)]
    assert row["report"]["image_id"] == DIGEST and row["report"]["pinned_services"] == ["api"]


async def test_upgrade_whose_backup_fails_starts_the_current_release_again_db(
    maint_conninfo: str, fresh_db: str, tmp_path: Path
) -> None:
    _record_check(fresh_db, "next-good", "ok", datetime.now(UTC))
    services = RecordedServices()

    async def broken(out: Path) -> BackupResult:
        raise RuntimeError("disk full")

    current, nxt = _compose(tmp_path, "current"), _compose(tmp_path, "next")
    with pytest.raises(RuntimeError):
        await upgrade(
            to_version="next-good",
            out=tmp_path / "upgrade",
            conninfo=maint_conninfo,
            compose_files=[current],
            to_compose_files=[nxt],
            services=services,
            take_backup=broken,
        )
    # The new release is never started without a backup; the current one comes back.
    assert services.calls == [("stop", [str(current)]), ("start", [str(current)])]
    [row] = _records(fresh_db, "upgrade")
    assert row["result"] == "failed" and "backup" not in row["report"]


# --- rollback -------------------------------------------------------------------------------------


async def test_rollback_without_a_pre_upgrade_backup_refuses_and_stops_nothing_db(
    maint_conninfo: str, fresh_db: str
) -> None:
    services = RecordedServices()
    with pytest.raises(RollbackRefused) as refused:
        await rollback(
            conninfo=maint_conninfo,
            passphrase=PASSPHRASE,
            restore_keys=_no_keys,
            services=services,
            restore_into=Snapshots(fresh_db).restore,
            reapply_state=_reapply_database_state,
            guard=_run_guard,
        )
    assert refused.value.code == "rollback.no_backup"
    assert services.calls == []


async def test_rollback_restores_backup_and_previous_image_db(
    maint_conninfo: str, fresh_db: str, tmp_path: Path
) -> None:
    """The pre-upgrade state comes back under the live name, the previous release starts, and the
    database it replaced is kept."""
    _record_check(fresh_db, "next-good", "ok", datetime.now(UTC))
    snaps = Snapshots(fresh_db)
    services = RecordedServices()
    await _upgrade(maint_conninfo, tmp_path, snaps, services)
    pre = checksums(maint_conninfo)

    # What the new release's migrate step did to the live database after the backup.
    _plant(fresh_db, "CREATE TABLE m17_setup.planted_by_next_release (id int)")
    _plant(fresh_db, "INSERT INTO m17_setup.planted_by_next_release VALUES (1)")
    services.calls.clear()

    result = await rollback(
        conninfo=maint_conninfo,
        passphrase=PASSPHRASE,
        restore_keys=_no_keys,
        services=services,
        restore_into=snaps.restore,
        reapply_state=_reapply_database_state,
        guard=_run_guard,
    )

    # The live name now holds the pre-upgrade state, and the planted change is gone from it.
    after = checksums(maint_conninfo)
    assert "m17_setup.planted_by_next_release" not in after
    for table in pre:
        if table == "m17_setup.maintenance_records":
            continue
        assert after[table] == pre[table], table
    # The replaced database is kept, change and all.
    assert result.replaced_database.startswith(f"{fresh_db}_replaced_")
    # (Read as the administrator: the planted table is the administrator's, not oaf_maint's.)
    with admin(result.replaced_database) as c:
        assert c.execute("SELECT * FROM m17_setup.planted_by_next_release").fetchall() == [(1,)]
    assert not any(n.startswith(RESTORE_PREFIX) for n in _databases())
    # The previous release starts; the upgraded one was stopped first.
    assert services.calls == [
        ("stop", [str(tmp_path / "next.yaml")]),
        ("start", [str(tmp_path / "current.yaml")]),
        ("ready", [str(tmp_path / "current.yaml")]),
    ]
    [row] = _records(fresh_db, "rollback")
    assert row["result"] == "ok" and row["report"]["replaced_database"] == result.replaced_database
    # The upgrade's own row came back open in the dump, and is closed as rolled back.
    [upgrade_row] = _records(fresh_db, "upgrade")
    assert upgrade_row["finished_at"] is not None
    assert upgrade_row["report"]["rolled_back_by"] == result.record_id


async def test_rollback_reapplies_database_level_state_and_runs_guard_db(
    install: Install, maint_conninfo: str, fresh_db: str, tmp_path: Path
) -> None:
    """The copy has no ``CONNECT`` grants and ``PUBLIC`` is not revoked on it; after the rollback
    the live database has both, because the command reapplied them."""
    _record_check(fresh_db, "next-good", "ok", datetime.now(UTC))
    snaps = Snapshots(fresh_db)
    await _upgrade(maint_conninfo, tmp_path, snaps, RecordedServices())

    guarded: list[str] = []

    def guard(conninfo: str) -> list[str]:
        guarded.append(conninfo)
        return _run_guard(conninfo)

    await rollback(
        conninfo=maint_conninfo,
        passphrase=PASSPHRASE,
        restore_keys=_no_keys,
        services=RecordedServices(),
        restore_into=snaps.restore,
        reapply_state=_reapply_database_state,
        guard=guard,
    )
    assert len(guarded) == 1 and f"dbname={RESTORE_PREFIX}" in guarded[0]
    with admin() as c:
        app_connect, public_connect = c.execute(
            "SELECT has_database_privilege('oaf_app', %s, 'CONNECT'),"
            " has_database_privilege('public', %s, 'CONNECT')",
            (fresh_db, fresh_db),
        ).fetchone()  # type: ignore[misc]
    assert app_connect is True
    assert public_connect is False
    # And a login can actually use it.
    with psycopg.connect(install.url("oaf_app", fresh_db)) as conn:
        assert conn.execute("SELECT 1").fetchone() == (1,)


async def test_rollback_refused_by_the_guard_leaves_the_live_database_alone_db(
    maint_conninfo: str, fresh_db: str, tmp_path: Path
) -> None:
    """The control for the guard: a finding on the copy refuses the swap."""
    _record_check(fresh_db, "next-good", "ok", datetime.now(UTC))
    snaps = Snapshots(fresh_db)
    services = RecordedServices()
    await _upgrade(maint_conninfo, tmp_path, snaps, services)
    # The copy carries a table no manifest pins, readable by an application role without row-level
    # security: what the guard is for.
    snaps.after_restore = (
        "CREATE SCHEMA m99_planted; CREATE TABLE m99_planted.unpinned (x int);"
        " GRANT USAGE ON SCHEMA m99_planted TO oaf_app;"
        " GRANT SELECT ON m99_planted.unpinned TO oaf_app"
    )
    live = checksums(maint_conninfo)
    services.calls.clear()

    with pytest.raises(RollbackRefused) as refused:
        await rollback(
            conninfo=maint_conninfo,
            passphrase=PASSPHRASE,
            restore_keys=_no_keys,
            services=services,
            restore_into=snaps.restore,
            reapply_state=_reapply_database_state,
            guard=_run_guard,
        )
    assert refused.value.code == "upgrade.guard_failed"
    assert "m99_planted" in refused.value.detail
    after = checksums(maint_conninfo)
    assert {k: v for k, v in after.items() if k != "m17_setup.maintenance_records"} == {
        k: v for k, v in live.items() if k != "m17_setup.maintenance_records"
    }
    assert not any(n.startswith(RESTORE_PREFIX) for n in _databases())
    assert not any(n.startswith(f"{fresh_db}_replaced_") for n in _databases())
    # Nothing changed, so the release that was running is started again.
    assert services.calls == [
        ("stop", [str(tmp_path / "next.yaml")]),
        ("start", [str(tmp_path / "next.yaml")]),
    ]
    rows = _records(fresh_db, "rollback")
    assert [r["result"] for r in rows] == ["failed"]


def _databases() -> list[str]:
    with admin() as c:
        return [str(r[0]) for r in c.execute("SELECT datname FROM pg_database").fetchall()]


async def test_rollback_never_falls_back_to_an_older_backup_db(
    maint_conninfo: str, fresh_db: str, tmp_path: Path
) -> None:
    """Two upgrades; the latest one's set is gone. Restoring the older set would undo both."""
    _record_check(fresh_db, "next-good", "ok", datetime.now(UTC))
    snaps = Snapshots(fresh_db)
    first = tmp_path / "first"
    first.mkdir()
    await _upgrade(maint_conninfo, first, snaps, RecordedServices())
    second = tmp_path / "second"
    second.mkdir()
    await _upgrade(maint_conninfo, second, snaps, RecordedServices())
    shutil.rmtree(second / "upgrade" / "backup")
    services = RecordedServices()
    with pytest.raises(RollbackRefused) as refused:
        await rollback(
            conninfo=maint_conninfo,
            passphrase=PASSPHRASE,
            restore_keys=_no_keys,
            services=services,
            restore_into=snaps.restore,
            reapply_state=_reapply_database_state,
            guard=_run_guard,
        )
    assert refused.value.code == "rollback.no_backup"
    assert "does not open" in refused.value.detail
    assert services.calls == [] and snaps.restored_into == []


async def test_rollback_restores_the_sets_master_keys_onto_the_key_volume_db(
    install: Install,
    maint_conninfo: str,
    fresh_db: str,
    tmp_path: Path,
    seeded: tuple[list[bytes], Path],
) -> None:
    """The restored database's keys come back from the same set, through M3's own restore."""
    sealed, live_keys = seeded
    _record_check(fresh_db, "next-good", "ok", datetime.now(UTC))
    snaps = Snapshots(fresh_db, sealed)
    await _upgrade(maint_conninfo, tmp_path, snaps, RecordedServices())
    # The key volume lost the key after the upgrade: only the set can bring it back.
    for f in live_keys.glob("*.key"):
        f.unlink()
    service = create_engine(install.url("oaf_vault_service", fresh_db), poolclass=NullPool)
    operator = create_engine(maint_conninfo, poolclass=NullPool)
    keys = MasterKeys(
        app=operator,
        service=service,
        master=LocalFileMasterKey(live_keys),
        backup_dir=live_keys,
        kms=False,
        rotation_period=timedelta(days=365),
        retention=timedelta(days=35),
        audit=_discard,
    )

    async def restore_keys(blobs: list[bytes], phrase: SecretStr) -> int:
        for blob in blobs:
            await keys.restore_from_backup(blob, phrase)
        return len(blobs)

    try:
        await rollback(
            conninfo=maint_conninfo,
            passphrase=PASSPHRASE,
            restore_keys=restore_keys,
            services=RecordedServices(),
            restore_into=snaps.restore,
            reapply_state=_reapply_database_state,
            guard=_run_guard,
        )
    finally:
        await service.dispose()
        await operator.dispose()
    [row] = _records(fresh_db, "rollback")
    assert row["result"] == "ok" and row["report"]["keys_restored"] == 1
    assert len(list(live_keys.glob("*.key"))) == 1


async def test_a_rollback_whose_key_restore_fails_can_be_run_again_db(
    install: Install,
    maint_conninfo: str,
    fresh_db: str,
    tmp_path: Path,
    seeded: tuple[list[bytes], Path],
) -> None:
    """M3 refuses a key after the swap: the upgrade stays unmarked in the database that is now
    live, still naming its backup, so a second rollback finds it and completes."""
    sealed, _ = seeded
    _record_check(fresh_db, "next-good", "ok", datetime.now(UTC))
    snaps = Snapshots(fresh_db, sealed)
    await _upgrade(maint_conninfo, tmp_path, snaps, RecordedServices())

    async def refused(_blobs: list[bytes], _p: SecretStr) -> int:
        raise MaintenanceError("sealed master-key backup 000 was refused (vault.key_not_found)")

    kw: dict[str, Any] = {
        "conninfo": maint_conninfo,
        "passphrase": PASSPHRASE,
        "restore_into": snaps.restore,
        "reapply_state": _reapply_database_state,
        "guard": _run_guard,
    }
    first = RecordedServices()
    with pytest.raises(MaintenanceError, match="refused"):
        await rollback(services=first, restore_keys=refused, **kw)
    # Not started: the database is rolled back but its keys are not back.
    assert [c[0] for c in first.calls] == ["stop"]
    [upgrade_row] = _records(fresh_db, "upgrade")
    assert upgrade_row["finished_at"] is None and "rolled_back_by" not in upgrade_row["report"]
    assert "backup" in upgrade_row["report"]

    second = RecordedServices()
    result = await rollback(services=second, restore_keys=_no_keys, **kw)
    [upgrade_row] = _records(fresh_db, "upgrade")
    assert upgrade_row["report"]["rolled_back_by"] == result.record_id
    assert [r["result"] for r in _records(fresh_db, "rollback")][-1] == "ok"
    # And a third finds nothing left to roll back.
    with pytest.raises(RollbackRefused, match="rollback.no_backup"):
        await rollback(services=RecordedServices(), restore_keys=_no_keys, **kw)


async def test_rollback_with_a_wrong_passphrase_stops_nothing_db(
    maint_conninfo: str, fresh_db: str, tmp_path: Path, seeded: tuple[list[bytes], Path]
) -> None:
    sealed, _ = seeded
    _record_check(fresh_db, "next-good", "ok", datetime.now(UTC))
    snaps = Snapshots(fresh_db, sealed)
    await _upgrade(maint_conninfo, tmp_path, snaps, RecordedServices())
    services = RecordedServices()
    with pytest.raises(RollbackRefused) as refused:
        await rollback(
            conninfo=maint_conninfo,
            passphrase=SecretStr("wrong"),
            restore_keys=_no_keys,
            services=services,
            restore_into=snaps.restore,
            reapply_state=_reapply_database_state,
            guard=_run_guard,
        )
    assert refused.value.code == "vault.backup_invalid"
    assert services.calls == [] and snaps.restored_into == []


def test_the_drill_sweep_drops_only_abandoned_copies_db(maint_conninfo: str, fresh_db: str) -> None:
    """Named in a drill record, lock free, nobody connected: dropped. Anything else: kept."""
    abandoned, locked, unrecorded = (drill_name(datetime.now(UTC)) for _ in range(3))
    malformed = "oaf_drill_by_hand"
    for name in (abandoned, locked, unrecorded, malformed):
        create_database(maint_conninfo, name)
    with admin(fresh_db) as c:
        for name in (abandoned, locked, malformed):
            c.execute(
                "INSERT INTO m17_setup.maintenance_records (id, kind, started_at, report)"
                " VALUES (%s, 'restore_drill', now(), %s::jsonb)",
                (uuid.uuid4(), json.dumps({"drill_database": name})),
            )
    held = hold_lock(maint_conninfo, DRILL_LOCK, locked)
    try:
        result = sweep_abandoned(
            maint_conninfo,
            prefix=DRILL_PREFIX,
            pattern=DRILL_NAME,
            kind="restore_drill",
            report_key="drill_database",
            namespace=DRILL_LOCK,
        )
    finally:
        held.close()
    assert result["dropped"] == [abandoned]
    assert result["in_use"] == [locked]
    assert not _exists(abandoned)
    assert _exists(locked) and _exists(unrecorded) and _exists(malformed)
    with admin() as c:
        for name in (locked, unrecorded, malformed):
            c.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(name)))


# --- restore-drill --------------------------------------------------------------------------------


@pytest.fixture
async def seeded(install: Install, fresh_db: str, tmp_path: Path) -> tuple[list[bytes], Path]:
    """An install with a master key, a tenant key wrapped under it and a secret under that; the
    sealed backup of the master key, as ``backup`` would carry it; and the live key directory."""
    key_dir = tmp_path / "live-keys"
    harness = RealVaultHarness(install, fresh_db, key_dir)
    await harness.start()
    try:
        ctx = await harness.context(await harness.tenant_with_key(), "session", "admin")
        await harness.vault.create_secret(
            ctx, "drill-seed", SecretValue(kind="api_key", fields={"api_key": SecretStr("sk-x")})
        )
        with admin(fresh_db) as c:
            [(key_id,)] = c.execute("SELECT key_id FROM m03_vault.master_keys").fetchall()
        sealed = [seal_backup(key_id, harness.master.key_material(key_id), PASSPHRASE)]
    finally:
        await harness.close()
    return sealed, key_dir


async def _no_workflows(_c: str) -> WorkflowsChecked:
    """The published-workflow check (oaf-api#69) as a copy with nothing published answers it.

    Supplied rather than defaulted: ``restore_drill`` takes the seam as a required argument, so a
    drill that checks no published workflow has to say so here rather than by omission. The real
    one is ``tests/m17/test_workflows_in_checks.py``.
    """
    return WorkflowsChecked(report={"ran": True})


async def _drill(
    install: Install, maint_conninfo: str, tmp_path: Path, snaps: Snapshots, **kw: Any
) -> Any:
    live = database_name(maint_conninfo)
    opener = m3_keys_opener(
        install.url("oaf_vault_service", live),
        rotation_period=timedelta(days=365),
        retention=timedelta(days=35),
        grace=timedelta(hours=6),
    )
    return await restore_drill(
        out=tmp_path / "drill",
        conninfo=maint_conninfo,
        passphrase=kw.pop("passphrase", PASSPHRASE),
        take_backup=snaps.take,
        restore_into=snaps.restore,
        reapply_state=_reapply_database_state,
        guard=_run_guard,
        open_keys=opener,
        check_files=files_checker(),
        check_workflows=_no_workflows,
    )


@pytest.fixture(autouse=True)
def _own_tempdir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The drill's private directories go under this test's own temporary root.

    The suite runs on several workers that share the runner's temporary directory, so a check over
    every ``oaf-drill-*`` there would see another worker's drill in flight.
    """
    root = tmp_path / "tmp"
    root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(root))


def _key_dirs() -> set[str]:
    return {p.name for p in Path(tempfile.gettempdir()).glob("oaf-drill-keys-*")}


def _files_dirs() -> set[str]:
    return {p.name for p in Path(tempfile.gettempdir()).glob("oaf-drill-files-*")}


async def test_restore_drill_passes_on_a_seeded_install_and_touches_nothing_db(
    install: Install,
    maint_conninfo: str,
    fresh_db: str,
    tmp_path: Path,
    seeded: tuple[list[bytes], Path],
) -> None:
    sealed, live_keys = seeded
    live_key_files = sorted(p.name for p in live_keys.iterdir())
    before = checksums(maint_conninfo)
    dirs_before = _key_dirs()
    snaps = Snapshots(fresh_db, sealed)

    result = await _drill(install, maint_conninfo, tmp_path, snaps)

    assert result.keys_restored == 1
    assert result.tables_compared > 0
    assert snaps.restored_into == [result.database]
    assert result.database.startswith(DRILL_PREFIX) and not _exists(result.database)
    # The install: only the run's own history moved, and its key volume was not written to.
    after = checksums(maint_conninfo)
    assert {k: v for k, v in after.items() if k != "m17_setup.maintenance_records"} == {
        k: v for k, v in before.items() if k != "m17_setup.maintenance_records"
    }
    assert sorted(p.name for p in live_keys.iterdir()) == live_key_files
    assert _key_dirs() == dirs_before
    [row] = _records(fresh_db, "restore_drill")
    assert row["result"] == "ok"
    assert row["report"]["drill_database_dropped"] is True
    assert row["report"]["key_dir_removed"] is True


async def test_restore_drill_fails_when_a_seeded_secret_is_missing_from_the_restore_db(
    install: Install,
    maint_conninfo: str,
    fresh_db: str,
    tmp_path: Path,
    seeded: tuple[list[bytes], Path],
) -> None:
    """The negative control: one seeded secret gone from what the set brought back."""
    sealed, _ = seeded
    snaps = Snapshots(fresh_db, sealed)
    snaps.after_restore = "DELETE FROM m03_vault.secrets WHERE name = 'drill-seed'"

    with pytest.raises(DrillFailed) as failed:
        await _drill(install, maint_conninfo, tmp_path, snaps)
    assert any(f.startswith("m03_vault.secrets:") for f in failed.value.failures), (
        failed.value.failures
    )
    assert not _exists(snaps.restored_into[0])
    [row] = _records(fresh_db, "restore_drill")
    assert row["result"] == "failed"


async def test_restore_drill_fails_on_a_wrong_passphrase_and_writes_no_key_anywhere_db(
    install: Install,
    maint_conninfo: str,
    fresh_db: str,
    tmp_path: Path,
    seeded: tuple[list[bytes], Path],
) -> None:
    sealed, live_keys = seeded
    live_key_files = sorted(p.name for p in live_keys.iterdir())
    dirs_before = _key_dirs()
    with pytest.raises(DrillFailed) as failed:
        await _drill(
            install, maint_conninfo, tmp_path, Snapshots(fresh_db, sealed),
            passphrase=SecretStr("wrong"),
        )  # fmt: skip
    assert any("vault.backup_invalid" in f for f in failed.value.failures), failed.value.failures
    assert sorted(p.name for p in live_keys.iterdir()) == live_key_files
    assert _key_dirs() == dirs_before


async def test_restore_drill_fails_when_the_set_lacks_the_active_key_db(
    install: Install,
    maint_conninfo: str,
    fresh_db: str,
    tmp_path: Path,
    seeded: tuple[list[bytes], Path],
) -> None:
    """A set that restores every row but carries no key: the data would not open."""
    with pytest.raises(DrillFailed) as failed:
        await _drill(install, maint_conninfo, tmp_path, Snapshots(fresh_db, []))
    assert any("active master key has no key file" in f for f in failed.value.failures)


# --- restore-drill: every file restores and decrypts (oaf-api#34) --------------------------------


class FilesSeed:
    """An install with stored files over two tenants, its live store and the sealed master key."""

    def __init__(self, sealed: list[bytes], store: Path, files: dict[str, str]) -> None:
        self.sealed = sealed
        self.store = store
        #: ``{file id: tenant id}``
        self.files = files


@pytest.fixture
async def seeded_files(install: Install, fresh_db: str, tmp_path: Path) -> FilesSeed:
    from oaf_kernel.testing.m18_files import TENANT_A, TENANT_B

    root = tmp_path / "live"
    root.mkdir()
    harness = RealFilesHarness(install, fresh_db, root, "local")
    await harness.start()
    files: dict[str, str] = {}
    try:
        for tenant, body in (
            (TENANT_A, b"drill file one"),
            (TENANT_B, b"drill file two, tenant B"),
            (TENANT_A, bytes(range(256)) * 600),  # several segments
        ):
            meta = await harness.store(
                tenant, OwnerRef(kind="run", id=await harness.run(tenant)), body
            )
            files[meta.id] = await harness.tenant(tenant)
        with admin(fresh_db) as c:
            [(key_id,)] = c.execute("SELECT key_id FROM m03_vault.master_keys").fetchall()
        sealed = [seal_backup(key_id, harness.vault.master.key_material(key_id), PASSPHRASE)]
    finally:
        await harness.close()
    return FilesSeed(sealed, harness.disk_root, files)


def _live_objects(store: Path) -> dict[str, bytes]:
    return {
        p.relative_to(store).as_posix(): p.read_bytes()
        for p in store.rglob("*")
        if p.is_file() and not p.is_symlink()
    }


async def test_restore_drill_every_file_restores_and_decrypts_db(
    install: Install,
    maint_conninfo: str,
    fresh_db: str,
    tmp_path: Path,
    seeded_files: FilesSeed,
) -> None:
    """The issue's third test: the drill restores every object of the set against the restored
    copy's rows, into a store of its own, and decrypts every file with keys M3 opens on the copy
    under the master keys the drill restored. The live store is not written to, and the drill's
    store is gone afterwards. Its negative controls are the three tests below."""
    live_before = _live_objects(seeded_files.store)
    files_dirs = _files_dirs()
    snaps = Snapshots(
        fresh_db, seeded_files.sealed, objects=seeded_files.store, maint=maint_conninfo
    )

    result = await _drill(install, maint_conninfo, tmp_path, snaps)

    assert result.files_verified == len(seeded_files.files) == 3
    [row] = _records(fresh_db, "restore_drill")
    assert row["result"] == "ok"
    assert row["report"]["objects_restored"] == 3
    assert row["report"]["objects_missing"] == 0
    assert row["report"]["files_store_removed"] is True
    assert _live_objects(seeded_files.store) == live_before
    assert _files_dirs() == files_dirs


def _tenant_entry(objects: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    entries = json.loads((objects / INDEX_NAME).read_text())
    return entries, next(e for e in entries if e["key"].startswith("tenants/"))


async def test_restore_drill_fails_when_a_file_in_the_set_does_not_decrypt_db(
    install: Install,
    maint_conninfo: str,
    fresh_db: str,
    tmp_path: Path,
    seeded_files: FilesSeed,
) -> None:
    """One object altered in the set **with its index entry rewritten to match**, so the restore's
    digest and size checks pass and only decryption can tell: the drill fails naming that file."""

    def tamper(objects: Path) -> None:
        entries, entry = _tenant_entry(objects)
        body = bytearray((objects / entry["key"]).read_bytes())
        body[5] ^= 0x40
        (objects / entry["key"]).write_bytes(bytes(body))
        entry["sha256"] = hashlib.sha256(bytes(body)).hexdigest()
        (objects / INDEX_NAME).write_text(json.dumps(entries))
        tampered.append(entry["key"].rsplit("/", 1)[-1])

    tampered: list[str] = []
    snaps = Snapshots(
        fresh_db, seeded_files.sealed, objects=seeded_files.store, maint=maint_conninfo
    )
    snaps.after_backup = tamper
    with pytest.raises(DrillFailed) as failed:
        await _drill(install, maint_conninfo, tmp_path, snaps)
    assert f"files: file {tampered[0]}: does not decrypt" in failed.value.failures
    [row] = _records(fresh_db, "restore_drill")
    assert row["result"] == "failed"


async def test_restore_drill_fails_when_a_file_is_missing_from_the_set_db(
    install: Install,
    maint_conninfo: str,
    fresh_db: str,
    tmp_path: Path,
    seeded_files: FilesSeed,
) -> None:
    """One object and its index entry removed after the backup: the set's own count no longer
    agrees, and the restored row's object did not come back."""

    def remove(objects: Path) -> None:
        entries, entry = _tenant_entry(objects)
        (objects / entry["key"]).unlink()
        (objects / INDEX_NAME).write_text(json.dumps([e for e in entries if e is not entry]))

    snaps = Snapshots(
        fresh_db, seeded_files.sealed, objects=seeded_files.store, maint=maint_conninfo
    )
    snaps.after_backup = remove
    with pytest.raises(DrillFailed) as failed:
        await _drill(install, maint_conninfo, tmp_path, snaps)
    assert any("did not come back whole" in f for f in failed.value.failures), failed.value
    assert any("index lists 2" in f for f in failed.value.failures), failed.value


async def test_restore_drill_fails_when_the_set_lacks_the_key_its_files_need_db(
    install: Install,
    maint_conninfo: str,
    fresh_db: str,
    tmp_path: Path,
    seeded_files: FilesSeed,
) -> None:
    """Objects whole, no master key: every file's data key fails to open, each named."""
    snaps = Snapshots(fresh_db, [], objects=seeded_files.store, maint=maint_conninfo)
    with pytest.raises(DrillFailed) as failed:
        await _drill(install, maint_conninfo, tmp_path, snaps)
    opened = [f for f in failed.value.failures if f.endswith("its data key could not be opened")]
    assert len(opened) == len(seeded_files.files), failed.value.failures
