# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""oaf-api#30 beyond the kernel suite's names: the sweep's exact-path reference rule (oaf-api#388's
follow-up), its tenant wall, the byte purge's predicate and its one argument, the installation
scope's keys and sweep, owner deletion, the sweep job queue, and P2-G14. Each refusal is paired
with the same call admitted, so a test cannot pass because nothing works."""

import asyncio
import hashlib
import os
import time
import uuid
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import psycopg
import pytest
from oaf_kernel.contracts.m18_files import PURGE_GRACE, OwnerRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.testing.m18_files import TENANT_A, TENANT_B

from oaf_api.m18_files import crypto, service
from oaf_api.m18_files.paths import installation_path, object_path
from tests.dbsupport import Install, admin
from tests.m18.harness import RealFilesHarness

PLANTED = b"planted bytes for the retention suite"


@pytest.fixture(params=["local", "fake"])
async def harness(
    request: pytest.FixtureRequest, install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealFilesHarness]:
    h = RealFilesHarness(install, fresh_db, tmp_path, request.param)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _code(step: object) -> str | None:
    try:
        await step  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def _run_owner(harness: RealFilesHarness, tenant: str = TENANT_A) -> OwnerRef:
    return OwnerRef(kind="run", id=await harness.run(tenant))


async def _second_write(harness: RealFilesHarness, tenant: str, file_id: str) -> str:
    """Another write of an existing file at a salt of its own -- what an upload that kept going
    after its claim was superseded leaves (oaf-api#388): same file id, another path."""
    tenant_id = await harness.tenant(tenant)
    salt = crypto.new_salt()
    key = object_path(tenant_id, file_id, salt)
    await harness.write_raw_object(key, b"a superseded write", resolved_tenant=tenant)
    return harness._label(key)


# --- the sweep: what "referenced" means ------------------------------------------------------


async def test_sweep_keeps_the_current_object_and_removes_a_superseded_write_of_the_same_file(
    harness: RealFilesHarness,
) -> None:
    live = await harness.store(TENANT_A, await _run_owner(harness), PLANTED)
    current = next(k for k in await harness.object_keys() if k.endswith(live.id))
    superseded = await _second_write(harness, TENANT_A, live.id)
    await harness.advance(PURGE_GRACE + timedelta(hours=1))
    report = await harness.sweep_tenant(TENANT_A)
    keys = await harness.object_keys()
    # The row points at its own salt: that object stays and still decrypts.
    assert current in keys
    assert await harness.read(live.id, tenant=TENANT_A) == PLANTED
    # The other write of the same file id is referenced by no row, so it goes.
    assert superseded not in keys
    assert report.orphans_removed == 1
    assert live.id not in await harness.deleted_file_keys()


async def test_sweep_leaves_a_young_unreferenced_object_alone(harness: RealFilesHarness) -> None:
    live = await harness.store(TENANT_A, await _run_owner(harness), PLANTED)
    superseded = await _second_write(harness, TENANT_A, live.id)
    await harness.advance(PURGE_GRACE - timedelta(minutes=5))
    report = await harness.sweep_tenant(TENANT_A)
    # A write in flight has bytes before its row (rule 3); nothing inside the grace is reconciled.
    assert superseded in await harness.object_keys()
    assert report.orphans_removed == 0


async def test_sweep_keeps_the_object_of_a_pending_upload_in_flight(
    harness: RealFilesHarness,
) -> None:
    owner = await _run_owner(harness)
    pending, link = await harness.create(TENANT_A, owner, max_size=len(PLANTED))
    redeemed = await harness.redeem(link)
    salt = await harness.files._claim(redeemed.credential.ctx, to_uuid(pending.id, "fil"))
    tenant_id = await harness.tenant(TENANT_A)
    in_flight = object_path(tenant_id, pending.id, salt)
    await harness.write_raw_object(
        in_flight, b"bytes of the claimed write", resolved_tenant=TENANT_A
    )
    await harness.advance(PURGE_GRACE + timedelta(hours=1))
    await harness.sweep_tenant(TENANT_A)
    # The pending row names this write's salt, so the row references it.
    assert harness._label(in_flight) in await harness.object_keys()


async def test_sweep_never_touches_another_tenants_objects(harness: RealFilesHarness) -> None:
    orphan_b, file_b = await harness.plant_orphan_object(TENANT_B, age=timedelta(days=3))
    orphan_a, file_a = await harness.plant_orphan_object(TENANT_A, age=timedelta(days=3))
    await harness.sweep_tenant(TENANT_A)
    keys = await harness.object_keys()
    assert orphan_a not in keys and file_a in await harness.deleted_file_keys()
    # Tenant B's orphan is B's sweep's to remove, under B's job credential, and only then.
    assert orphan_b in keys and file_b not in await harness.deleted_file_keys()
    await harness.sweep_tenant(TENANT_B)
    assert orphan_b not in await harness.object_keys()


async def test_sweep_keeps_the_tombstone_row_after_purging_its_bytes(
    harness: RealFilesHarness,
) -> None:
    f = await harness.store(TENANT_A, await _run_owner(harness), PLANTED)
    await harness.delete(f.id, tenant=TENANT_A)
    await harness.advance(PURGE_GRACE + timedelta(seconds=1))
    first = await harness.sweep_tenant(TENANT_A)
    again = await harness.sweep_tenant(TENANT_A)
    assert first.objects_deleted == 1 and first.keys_deleted == 1
    assert again.objects_deleted == 0 and again.keys_deleted == 0  # idempotent
    with admin(harness.database) as c:
        row = c.execute(
            "SELECT state, purged_at IS NOT NULL FROM m18_files.files WHERE id = %s",
            (to_uuid(f.id, "fil"),),
        ).fetchone()
    assert row == ("tombstoned", True)


# --- retention and owners --------------------------------------------------------------------


async def test_delete_owner_files_tombstones_pinned_files_too(harness: RealFilesHarness) -> None:
    owner = await _run_owner(harness)
    kept = await harness.store(TENANT_A, owner, PLANTED)
    pinned = await harness.store(TENANT_A, owner, b"pinned")
    await harness.pin(pinned.id, tenant=TENANT_A)
    other = await harness.store(TENANT_A, await _run_owner(harness), b"another owner")
    assert await harness.delete_owner_files(TENANT_A, owner) == 2
    assert (await harness.get(kept.id, tenant=TENANT_A)).state == "tombstoned"
    assert (await harness.get(pinned.id, tenant=TENANT_A)).state == "tombstoned"
    assert (await harness.get(other.id, tenant=TENANT_A)).state == "stored"
    reasons = [e.payload["reason"] for e in await harness.events() if e.type == "file.file.deleted"]
    assert reasons == ["owner_deleted", "owner_deleted"]


async def test_owner_operations_refuse_an_owner_the_caller_cannot_see(
    harness: RealFilesHarness,
) -> None:
    owner_b = await _run_owner(harness, TENANT_B)
    await harness.store(TENANT_B, owner_b, PLANTED)
    ctx_a = await harness.context(TENANT_A, "session", "owner")
    for step in (
        harness.files.set_owner_expiry(ctx_a, owner_b, harness.now()),
        harness.files.delete_owner_files(ctx_a, owner_b),
    ):
        assert await _code(step) == "file.owner_not_found"
    # The same calls in B's own tenant are admitted.
    assert await harness.delete_owner_files(TENANT_B, owner_b) == 1


async def test_a_run_credential_sets_expiry_on_its_own_run_only(harness: RealFilesHarness) -> None:
    own, other = await harness.run(TENANT_A), await harness.run(TENANT_A)
    await harness.store(TENANT_A, OwnerRef(kind="run", id=other), PLANTED)
    await harness.store(TENANT_A, OwnerRef(kind="run", id=own), PLANTED)
    ctx = await harness._run_context(TENANT_A, own)
    when = harness.now() + timedelta(days=1)
    refused = harness.files.set_owner_expiry(ctx, OwnerRef(kind="run", id=other), when)
    assert await _code(refused) == "file.owner_not_found"
    assert await harness.files.set_owner_expiry(ctx, OwnerRef(kind="run", id=own), when) == 1


async def test_pinned_file_of_deleted_run_readable_by_admin_only(
    harness: RealFilesHarness,
) -> None:
    run_id = await harness.run(TENANT_A)
    f = await harness.store(TENANT_A, OwnerRef(kind="run", id=run_id), PLANTED)
    unpinned = await harness.store(TENANT_A, OwnerRef(kind="run", id=run_id), b"unpinned")
    await harness.pin(f.id, tenant=TENANT_A)
    del harness.runs.rows[run_id]  # M9 no longer knows the run
    for role in ("admin", "owner"):
        ctx = await harness.context(TENANT_A, "session", role)
        assert (await harness.files.get_file(ctx, f.id)).id == f.id
    for role in ("builder", "operator", "viewer"):
        ctx = await harness.context(TENANT_A, "session", role)
        assert await _code(harness.files.get_file(ctx, f.id)) == "file.not_found"
    # Only a pinned file outlives its run this way: an unpinned one is not found even for an admin.
    admin_ctx = await harness.context(TENANT_A, "session", "admin")
    assert await _code(harness.files.get_file(admin_ctx, unpinned.id)) == "file.not_found"


# --- the job queue ---------------------------------------------------------------------------


async def test_enqueue_sweep_jobs_queues_one_per_active_tenant_and_dequeue_mints_a_job(
    harness: RealFilesHarness, install: Install
) -> None:
    a, b = (
        to_uuid(await harness.tenant(TENANT_A), "ten"),
        to_uuid(await harness.tenant(TENANT_B), "ten"),
    )
    with admin(harness.database) as c:
        c.execute("UPDATE oaf.tenant_links SET state = 'deleted' WHERE tenant_id = %s", (b,))
        before = c.execute(
            "SELECT count(*) FROM oaf.tenant_links WHERE state = 'active'"
        ).fetchone()
    assert before is not None
    with psycopg.connect(install.url("oaf_worker", harness.database), autocommit=True) as w:
        first = w.execute("SELECT oaf.enqueue_sweep_jobs()").fetchone()
        second = w.execute("SELECT oaf.enqueue_sweep_jobs()").fetchone()
        taken = w.execute(
            "SELECT job_tenant_id, job_kind, credential FROM oaf.dequeue_job()"
        ).fetchall()
    assert first is not None and first[0] == before[0] and second == (0,)
    with admin(harness.database) as c:
        queued = {
            r[0]
            for r in c.execute(
                "SELECT tenant_id FROM oaf.jobs WHERE kind = 'file_sweep'"
            ).fetchall()
        }
    assert a in queued and b not in queued  # a deleted tenant is not swept
    assert taken and taken[0][1] == "file_sweep" and taken[0][2].startswith("oafj_ten_")
    bearer_hash = hashlib.sha256(taken[0][2].encode()).hexdigest()
    with admin(harness.database) as c:
        kind = c.execute(
            "SELECT kind FROM oaf.credentials WHERE hash = %s", (bearer_hash,)
        ).fetchone()
    assert kind == ("job",)


async def test_no_application_login_but_the_worker_enqueues_sweeps(
    harness: RealFilesHarness, install: Install
) -> None:
    for role in ("oaf_app", "oaf_auth"):
        with psycopg.connect(install.url(role, harness.database)) as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute("SELECT oaf.enqueue_sweep_jobs()")


# --- the tenant byte purge -------------------------------------------------------------------


async def test_tenant_purge_waits_while_the_tenant_row_exists(harness: RealFilesHarness) -> None:
    await harness.store(TENANT_B, await _run_owner(harness, TENANT_B), PLANTED)
    tenant_b = to_uuid(await harness.tenant(TENANT_B), "ten")
    with admin(harness.database) as c:
        # Tombstoned by M2's deletion, but its grace-end purge has not removed the row yet.
        c.execute("INSERT INTO m18_files.tenant_tombstones (tenant_id) VALUES (%s)", (tenant_b,))
    await harness.advance(timedelta(days=3))
    assert await harness.purge_deleted_tenants() == 0
    assert any(k.startswith(f"tenants/{TENANT_B}/") for k in await harness.object_keys())
    assert (await harness.purge_health()).stalled == 0  # never claimed: not stalled
    # Once the row is gone, the same run purges it.
    with admin(harness.database) as c:
        c.execute("DELETE FROM oaf.tenant_links WHERE tenant_id = %s", (tenant_b,))
    assert await harness.purge_deleted_tenants() == 1
    assert not any(k.startswith(f"tenants/{TENANT_B}/") for k in await harness.object_keys())


async def test_tenant_purge_leaves_every_other_tenant_and_keeps_the_tombstone(
    harness: RealFilesHarness,
) -> None:
    kept = await harness.store(TENANT_A, await _run_owner(harness), PLANTED)
    await harness.store(TENANT_B, await _run_owner(harness, TENANT_B), PLANTED)
    await harness.tombstone_tenant(TENANT_B)
    await harness.advance(PURGE_GRACE + timedelta(seconds=1))
    assert await harness.purge_deleted_tenants() == 1
    assert await harness.read(kept.id, tenant=TENANT_A) == PLANTED
    # Rows and objects of the purged tenant are both gone (review round 1 on oaf-api#398).
    tenant_b = to_uuid(await harness.tenant(TENANT_B), "ten")
    with admin(harness.database) as c:
        left = c.execute(
            "SELECT (SELECT count(*) FROM m18_files.files WHERE tenant_id = %(t)s) "
            "+ (SELECT count(*) FROM m18_files.outbox WHERE tenant_id = %(t)s)",
            {"t": tenant_b},
        ).fetchone()
    assert left == (0,)
    assert not any(k.startswith(f"tenants/{TENANT_B}/") for k in await harness.object_keys())
    # The id stays refused at creation (A6): the tombstone is marked purged, never deleted.
    assert await harness.is_tenant_id_tombstoned(TENANT_B) is True
    assert await harness.purge_deleted_tenants() == 0  # and is never claimed again


async def test_complete_tenant_purge_refuses_a_tombstone_that_was_not_claimed(
    harness: RealFilesHarness, install: Install
) -> None:
    await harness.tombstone_tenant(TENANT_B)
    tenant_b = to_uuid(await harness.tenant(TENANT_B), "ten")
    await harness.advance(PURGE_GRACE + timedelta(seconds=1))
    with psycopg.connect(harness.maint_url(), options="-c role=oaf_maint") as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT oaf.complete_tenant_purge(%s)", (tenant_b,))
        conn.rollback()
        assert conn.execute("SELECT oaf.claim_tenant_purge()").fetchone() == (tenant_b,)
        conn.execute("SELECT oaf.complete_tenant_purge(%s)", (tenant_b,))


async def test_purge_prefix_refuses_anything_but_a_tenant_id(tmp_path: Path) -> None:
    from oaf_api.m18_files.store_local import LocalDiskStore

    root = tmp_path / "objects"
    (root / "installation" / "extension_archive").mkdir(parents=True)
    (root / "installation" / "extension_archive" / "kept").write_bytes(b"code")
    store = LocalDiskStore(root).bound(None)
    for wrong in ("../installation", "installation", "", "ten_" + "0" * 31, "ten_x/../.."):
        with pytest.raises(ApiError) as caught:
            await store.purge_prefix(wrong)
        assert caught.value.code == "file.storage_refused"
    assert (root / "installation" / "extension_archive" / "kept").exists()
    assert await store.purge_prefix("ten_" + "0" * 32) == 0


async def test_purge_definers_are_the_maintenance_logins_alone(
    harness: RealFilesHarness, install: Install
) -> None:
    """The claim is the maintenance logins' alone. ``purge_health`` has one more caller, M13's
    platform health under the API's login (contract M18 section 2; oaf-api#36), and no other."""
    refused = {
        "oaf_app": ("SELECT oaf.claim_tenant_purge()",),
        "oaf_worker": ("SELECT oaf.claim_tenant_purge()", "SELECT * FROM m18_files.purge_health()"),
        "oaf_auth": ("SELECT oaf.claim_tenant_purge()", "SELECT * FROM m18_files.purge_health()"),
    }
    for role, calls in refused.items():
        with psycopg.connect(install.url(role, harness.database)) as conn:
            for call in calls:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    conn.execute(call)
                conn.rollback()
    with psycopg.connect(install.url("oaf_app", harness.database)) as conn:
        row = conn.execute(
            "SELECT stalled, failed_attempts FROM m18_files.purge_health()"
        ).fetchone()
        assert row == (0, 0)


# --- installation scope ----------------------------------------------------------------------


async def test_installation_object_key_comes_from_the_row_not_the_digest(
    harness: RealFilesHarness,
) -> None:
    await harness.put_installation_object("extension_archive", "sha256:planted-key", b"code")
    keys = [k for k in await harness.object_keys() if k.startswith("installation/")]
    assert len(keys) == 1 and "planted-key" not in keys[0]
    for wrong in ("../../tenants/x", "sha256:a/b", "sha256:", "no-algorithm"):
        with pytest.raises(ApiError) as caught:
            await harness.put_installation_object("extension_archive", wrong, b"code")
        assert caught.value.code == "request.validation"


async def test_installation_object_needs_a_run_credential(harness: RealFilesHarness) -> None:
    digest = "sha256:planted-kind"
    await harness.put_installation_object("builtin_package", digest, b"code")
    ctx = await harness.context(TENANT_A, "session", "owner")
    stream = harness.installation.get_installation_object_for_run(ctx, "builtin_package", digest)
    assert await _code(stream.__anext__()) == "auth.credential_kind_not_accepted"


async def test_installation_sweep_removes_only_unreferenced_installation_objects(
    harness: RealFilesHarness,
) -> None:
    await harness.put_installation_object("extension_archive", "sha256:planted-kept", b"kept")
    tenant_file = await harness.store(TENANT_A, await _run_owner(harness), PLANTED)
    with admin(harness.database) as c:
        c.execute("DELETE FROM m18_files.installation_objects")  # the row of a removed package
    await harness.put_installation_object("extension_archive", "sha256:planted-live", b"live")
    await harness.advance(PURGE_GRACE + timedelta(hours=1))
    report = await harness.maintenance.sweep_installation()
    installed = [k for k in await harness.object_keys() if k.startswith("installation/")]
    assert report.orphans_removed == 1 and len(installed) == 1
    # A tenant's object is not the installation sweep's at all.
    assert await harness.read(tenant_file.id, tenant=TENANT_A) == PLANTED


async def test_no_tenant_credential_holds_a_write_privilege_on_installation_objects(
    harness: RealFilesHarness,
) -> None:
    """The suite's own name inserts a row missing a NOT NULL column, so a constraint refuses it
    whatever the grants say. This one inserts a complete row and requires the refusal to be a
    missing privilege, under every tenant kind that reaches the table through the API login."""
    from oaf_kernel.testing.m01_identity import DbRefused

    complete = (
        "insert into m18_files.installation_objects "
        "(kind, identity_digest, size, content_digest) "
        "values ('extension_archive', 'sha256:planted-write', 1, '" + "0" * 64 + "')"
    )
    for kind in ("session", "api_key", "run", "job"):
        for statement in (
            complete,
            "update m18_files.installation_objects set size = 2",
            "delete from m18_files.installation_objects",
        ):
            with pytest.raises(DbRefused) as caught:
                await harness.db(kind, statement)
            assert caught.value.privilege, (kind, statement, str(caught.value))
    # The read the API does need is admitted.
    assert await harness.db("session", "select count(*) from m18_files.installation_objects")


# --- the fence: a completion racing a sweep (review round 1 on oaf-api#398) ------------------
#
# Each test holds the sweep inside its delete -- after it has decided and while it holds the fence
# -- starts the completion, sees that it waits, then lets the sweep finish. The completion must
# then be refused, and no live row may point at the deleted object or key. Each is paired with
# the same completion made before the sweep, which is admitted and keeps both halves.


class _Gate:
    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def wait(self) -> None:
        self.entered.set()
        await self.release.wait()


class _GatedStores:
    """The harness's store, with every tenant-object delete held at the gate."""

    def __init__(self, inner: Any, gate: _Gate) -> None:
        self._inner = inner
        self._gate = gate

    def bound(self, database_tenant: str | None) -> Any:
        inner = self._inner.bound(database_tenant)
        gate = self._gate

        class _Bound:
            def __getattr__(self, name: str) -> Any:
                return getattr(inner, name)

            async def delete(self, resolved_tenant: str, key: str) -> None:
                await gate.wait()
                await inner.delete(resolved_tenant, key)

        return _Bound()


async def _orphan_write(
    harness: RealFilesHarness, *, key_age: timedelta, object_age: timedelta
) -> tuple[str, bytes, bytes]:
    """What a ``store_file`` has written before its row: a key and an object, aged as asked."""
    tenant_id = await harness.tenant(TENANT_A)
    file_id = new_id("fil")
    ctx = await harness._issuer(TENANT_A)
    data_key = (await harness.vault.real.create_file_key(ctx, file_id)).key.get_secret_value()
    salt = crypto.new_salt()
    key = object_path(tenant_id, file_id, salt)
    plain = b"racing bytes"
    sealed = crypto.seal_stream(
        crypto.object_key(data_key, salt, tenant_id, file_id), tenant_id, file_id, _one(plain)
    )
    await harness.disk.bound(tenant_id).put(tenant_id, key, sealed)
    with admin(harness.database) as c:
        c.execute(
            "UPDATE m03_vault.file_keys SET created_at = now() - %s WHERE file_id = %s",
            (key_age, to_uuid(file_id, "fil")),
        )
    path = harness.disk_root / key
    when = time.time() - object_age.total_seconds()
    os.utime(path, (when, when))
    return file_id, salt, plain


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


async def _complete_store(
    harness: RealFilesHarness, file_id: str, salt: bytes, plain: bytes
) -> Any:
    ctx = await harness._issuer(TENANT_A)
    owner = OwnerRef(kind="run", id=await harness.run(TENANT_A))
    body = service._Metered(_one(plain), None)
    async for _ in body.stream():  # the size and digest a streamed write records
        pass
    return await harness.files._commit_stored(
        ctx,
        await harness.tenant(TENANT_A),
        to_uuid(file_id, "fil"),
        owner,
        "r.txt",
        "text/plain",
        body,
        salt,
    )


def _live_row(harness: RealFilesHarness, file_id: str) -> bool:
    with admin(harness.database) as c:
        row = c.execute(
            "SELECT 1 FROM m18_files.files WHERE id = %s AND purged_at IS NULL",
            (to_uuid(file_id, "fil"),),
        ).fetchone()
    return row is not None


async def _race(harness: RealFilesHarness, gate: _Gate, completion: Any) -> str | None:
    sweep = asyncio.create_task(harness.sweep_tenant(TENANT_A))
    await asyncio.wait_for(gate.entered.wait(), 30)
    racing = asyncio.create_task(_code(completion))
    await asyncio.sleep(0.5)
    assert not racing.done(), "the completion did not wait for the sweep's fence"
    gate.release.set()
    await asyncio.wait_for(sweep, 30)
    return await asyncio.wait_for(racing, 30)


@pytest.fixture
async def local(install: Install, fresh_db: str, tmp_path: Path) -> AsyncIterator[RealFilesHarness]:
    h = RealFilesHarness(install, fresh_db, tmp_path, "local")
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def test_a_store_completion_racing_the_object_sweep_is_refused(
    local: RealFilesHarness,
) -> None:
    harness = local
    # A young key (the key step keeps it) and an old object (the object step takes it).
    file_id, salt, plain = await _orphan_write(
        harness, key_age=timedelta(0), object_age=timedelta(days=2)
    )
    gate = _Gate()
    harness.files._store = _GatedStores(harness.disk, gate)
    code = await _race(harness, gate, _complete_store(harness, file_id, salt, plain))
    assert code == "file.storage_unavailable"
    assert not _live_row(harness, file_id)


async def test_a_store_completion_racing_the_key_sweep_is_refused(
    local: RealFilesHarness,
) -> None:
    harness = local
    # An old key (the key step takes it) and a young object (the object step keeps it).
    file_id, salt, plain = await _orphan_write(
        harness, key_age=timedelta(days=2), object_age=timedelta(0)
    )
    gate = _Gate()
    real_delete = harness.keys.delete_file_key

    async def gated(ctx: Any, fid: str) -> None:
        await gate.wait()
        await real_delete(ctx, fid)

    harness.keys.delete_file_key = gated  # type: ignore[method-assign]
    code = await _race(harness, gate, _complete_store(harness, file_id, salt, plain))
    assert code == "file.storage_unavailable"
    assert not _live_row(harness, file_id)


async def test_a_store_completion_before_the_sweep_keeps_its_object_and_key(
    local: RealFilesHarness,
) -> None:
    harness = local
    file_id, salt, plain = await _orphan_write(
        harness, key_age=timedelta(days=2), object_age=timedelta(days=2)
    )
    stored = await _complete_store(harness, file_id, salt, plain)
    await harness.sweep_tenant(TENANT_A)
    assert await harness.read(stored.id, tenant=TENANT_A) == plain
    assert file_id not in await harness.deleted_file_keys()


async def test_an_installation_row_racing_the_installation_sweep_is_refused(
    local: RealFilesHarness,
) -> None:
    harness = local
    object_id = uuid.uuid4()
    key = installation_path("extension_archive", object_id)
    installation = harness.disk.installation()
    await installation.put(key, _one(b"code"))
    when = time.time() - timedelta(days=2).total_seconds()
    os.utime(harness.disk_root / key, (when, when))
    gate = _Gate()

    class _GatedInstallation:
        def __getattr__(self, name: str) -> Any:
            return getattr(installation, name)

        async def delete(self, k: str) -> None:
            await gate.wait()
            await installation.delete(k)

    harness.maintenance._installation = _GatedInstallation()  # type: ignore[assignment]
    sweep = asyncio.create_task(harness.maintenance.sweep_installation())
    await asyncio.wait_for(gate.entered.wait(), 30)
    racing = asyncio.create_task(
        _code(
            harness.installation._record_row(
                object_id, "extension_archive", "sha256:planted-race", b"code"
            )
        )
    )
    await asyncio.sleep(0.5)
    assert not racing.done(), "the row did not wait for the sweep's fence"
    gate.release.set()
    await asyncio.wait_for(sweep, 30)
    assert await asyncio.wait_for(racing, 30) == "file.storage_unavailable"
    with admin(harness.database) as c:
        assert c.execute("SELECT count(*) FROM m18_files.installation_objects").fetchone() == (0,)
    # The same row written before the sweep is admitted and keeps its object.
    await installation.put(key, _one(b"code"))
    await harness.installation._record_row(
        object_id, "extension_archive", "sha256:planted-race", b"code"
    )
    harness.maintenance._installation = installation  # type: ignore[assignment]
    await harness.advance(timedelta(days=2))
    assert (await harness.maintenance.sweep_installation()).orphans_removed == 0
