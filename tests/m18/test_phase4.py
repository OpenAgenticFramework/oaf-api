# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18 at phase 4 (oaf-api#65, phase 4 Task 5i): outputs by reference and email attachments.

* **Attachments.** M11's email-intake job stores an inbound message's attachments as files of its
  trigger, under the ``job`` credential ``oaf.dequeue_firing_job`` minted for that one
  ``email_firing`` row (ruling R6). It reaches its own trigger's files and nothing else: not
  another trigger's, not a run's, and not another tenant's. A plain job (the sweep) and a job
  bound to any other source store nothing. The files wall (``m18_files/0009_phase4``) says the
  same at the database, whatever the service decides.
* **Outputs by reference.** A node output past the run's threshold is stored by M9 as JSON Lines
  (``application/x-ndjson``) owned by the run, under the run credential, and follows the run's
  retention like any other file of the run.
* **Bounds.** ``store_file`` reads no further than its cap: 25 MiB under the intake job (one
  inbound message's limit), the ``createFile`` maximum for everyone else.
* **Integrity.** A whole read is checked against the digest recorded at write.

Each refusal is paired with the same step admitted, so a check that refused everybody could not
pass.
"""

import base64
import hashlib
import json
import secrets
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m18_files import (
    INTAKE_FILE_MAX_BYTES,
    FileMeta,
    OwnerRef,
    StoreIntakeFile,
)
from oaf_kernel.db import create_engine
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.testing.m01_identity import DbRefused
from oaf_kernel.testing.m18_files import TENANT_A, TENANT_B
from pydantic import SecretStr

from oaf_api.m18_files import service
from oaf_api.m18_files.internal import FilesInternal
from tests.dbsupport import Install, admin
from tests.m18.harness import RealFilesHarness

ATTACHMENT = b"%PDF-1.7 planted attachment"


@pytest.fixture
async def harness(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealFilesHarness]:
    h = RealFilesHarness(install, fresh_db, tmp_path, "local")
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _chunks(data: bytes) -> AsyncIterator[bytes]:
    yield data


async def _bound_job(
    harness: RealFilesHarness, tenant: str, source_kind: str, trigger: str
) -> TenantContext:
    """A ``job`` credential bound as ``oaf.dequeue_firing_job`` binds one: its source kind, the
    job row as its subject and source, and ``{trigger_id, firing_key}`` as its scope."""
    job = new_id("job")
    bearer = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
    scope = {"trigger_id": str(to_uuid(trigger, "trg")), "firing_key": "<planted@mail.test>"}
    with admin(harness.database) as c:
        c.execute(
            "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at, "
            "bound_source_kind, bound_source_id, bound_scope) "
            "VALUES (%s, %s, 'job', %s, now() + interval '15 minutes', %s, %s, %s::jsonb)",
            (
                bearer,
                to_uuid(await harness.tenant(tenant), "ten"),
                to_uuid(job, "job"),
                source_kind,
                to_uuid(job, "job"),
                json.dumps(scope),
            ),
        )
    return TenantContext(
        tenant_id=await harness.tenant(tenant),
        actor=Actor(kind="job", id=job),
        credential="job",
        credential_hash=SecretStr(bearer),
        source="system",
        request_id=new_id("req"),
    )


def _trigger(trigger_id: str) -> OwnerRef:
    return OwnerRef(kind="trigger", id=trigger_id)


async def _store(
    harness: RealFilesHarness, ctx: TenantContext, owner: OwnerRef, data: bytes = ATTACHMENT
) -> FileMeta:
    return await harness.files.store_file(
        ctx, owner, "invoice.pdf", "application/pdf", _chunks(data)
    )


async def _refused(harness: RealFilesHarness, ctx: TenantContext, owner: OwnerRef) -> str:
    with pytest.raises(ApiError) as refused:
        await _store(harness, ctx, owner)
    return refused.value.code


def _rows_of(harness: RealFilesHarness, owner_id: str) -> int:
    with admin(harness.database) as c:
        row = c.execute("SELECT count(*) FROM m18_files.files WHERE owner_id = %s", (owner_id,))
        found = row.fetchone()
    assert found is not None
    return int(found[0])


# --- email attachments (ruling R6) -----------------------------------------------------------


async def test_intake_job_credential_may_store_attachment_for_its_trigger(
    harness: RealFilesHarness,
) -> None:
    trigger = new_id("trg")
    job = await _bound_job(harness, TENANT_A, "email_firing", trigger)
    stored = await _store(harness, job, _trigger(trigger))
    assert stored.owner == _trigger(trigger)
    assert (stored.state, stored.size, stored.content_type) == (
        "stored",
        len(ATTACHMENT),
        "application/pdf",
    )
    # Someone who may read the trigger reads it back whole, checked against its digest.
    assert await harness.read(stored.id, tenant=TENANT_A) == ATTACHMENT
    with admin(harness.database) as c:
        row = c.execute(
            "SELECT digest FROM m18_files.files WHERE id = %s", (to_uuid(stored.id, "fil"),)
        ).fetchone()
    assert row is not None and row[0] == hashlib.sha256(ATTACHMENT).hexdigest()
    stored_events = [e for e in await harness.events() if e.payload.get("file_id") == stored.id]
    assert [e.type for e in stored_events] == ["file.file.stored"]


async def test_job_cannot_store_for_another_trigger(harness: RealFilesHarness) -> None:
    mine, other = new_id("trg"), new_id("trg")
    job = await _bound_job(harness, TENANT_A, "email_firing", mine)
    assert await _refused(harness, job, _trigger(other)) == "file.owner_not_found"
    assert _rows_of(harness, other) == 0
    # Nor for any owner that is not its trigger: a run, or its trigger's id under another kind.
    run_owner = OwnerRef(kind="run", id=await harness.run(TENANT_A))
    assert await _refused(harness, job, run_owner) == "file.owner_not_found"
    assert await _refused(harness, job, OwnerRef(kind="workflow", id=mine)) == (
        "file.owner_not_found"
    )
    # A job bound to another kind of firing, for this very trigger, stores nothing; nor does a
    # plain job (the sweep's).
    webhook = await _bound_job(harness, TENANT_A, "webhook_firing", mine)
    assert await _refused(harness, webhook, _trigger(mine)) == "file.owner_not_found"
    sweep = await harness.dequeued_job(TENANT_A, "file_sweep")
    assert await _refused(harness, sweep, _trigger(mine)) == "file.owner_not_found"
    assert _rows_of(harness, mine) == 0
    # The pairing: the same job stores for its own trigger.
    assert (await _store(harness, job, _trigger(mine))).owner == _trigger(mine)
    assert _rows_of(harness, mine) == 1


async def test_dead_intake_job_stores_nothing(harness: RealFilesHarness) -> None:
    trigger = new_id("trg")
    job = await _bound_job(harness, TENANT_A, "email_firing", trigger)
    assert (await _store(harness, job, _trigger(trigger))).state == "stored"
    with admin(harness.database) as c:
        c.execute(
            "UPDATE oaf.credentials SET revoked = true WHERE hash = %s",
            (job.credential_hash.get_secret_value(),),
        )
    with pytest.raises(ApiError):
        await _store(harness, job, _trigger(trigger))
    assert _rows_of(harness, trigger) == 1


async def test_files_wall_admits_a_firing_job_on_its_own_triggers_rows_only(
    harness: RealFilesHarness,
) -> None:
    """The database's half, as the API login: under the intake job a statement sees and writes
    its trigger's rows and no other, a job bound to another source sees none, another tenant's
    intake job sees none of this tenant's, and the sweep's plain job still sees the whole tenant."""
    mine, other = new_id("trg"), new_id("trg")
    job = await _bound_job(harness, TENANT_A, "email_firing", mine)
    own = await _store(harness, job, _trigger(mine))
    session = await harness.context(TENANT_A, "session", "admin")
    theirs = await _store(harness, session, _trigger(other))
    run_file = await harness.store(
        TENANT_A, OwnerRef(kind="run", id=await harness.run(TENANT_A)), b"x"
    )

    select = "SELECT id FROM m18_files.files ORDER BY id"
    assert await harness._as(harness.engine, job, select, None) == [own.id]
    insert = (
        "INSERT INTO m18_files.files (id, tenant_id, owner_kind, owner_id, name, content_type, "
        "max_size) VALUES (gen_random_uuid(), oaf.current_tenant(), 'trigger', :o, 'p', "
        "'text/plain', 1)"
    )
    with pytest.raises(DbRefused, match="row-level security"):
        await harness._as(harness.engine, job, insert, {"o": other})
    assert await harness._as(harness.engine, job, insert, {"o": mine}) == 1
    rename = "UPDATE m18_files.files SET name = 'planted' WHERE id = :id"
    for untouched in (theirs.id, run_file.id):
        assert await harness._as(harness.engine, job, rename, {"id": untouched}) == 0

    webhook = await _bound_job(harness, TENANT_A, "webhook_firing", mine)
    assert await harness._as(harness.engine, webhook, select, None) == []
    elsewhere = await _bound_job(harness, TENANT_B, "email_firing", mine)
    assert await harness._as(harness.engine, elsewhere, select, None) == []

    everything = set(await harness.db("job", select, None))
    assert {own.id, theirs.id, run_file.id} <= everything


# --- outputs by reference ----------------------------------------------------------------------


async def test_large_output_file_follows_run_retention(harness: RealFilesHarness) -> None:
    run_id = await harness.run(TENANT_A)
    owner = OwnerRef(kind="run", id=run_id)
    items = b"".join(
        json.dumps({"row": i, "text": "planted " * 16}).encode() + b"\n" for i in range(20_000)
    )
    stored = await harness.store(
        TENANT_A,
        owner,
        items,
        name="output.jsonl",
        content_type="application/x-ndjson",
        kind="run",
        run_id=run_id,
    )
    assert (stored.content_type, stored.size, stored.expires_at) == (
        "application/x-ndjson",
        len(items),
        None,
    )
    assert await harness.read(stored.id, tenant=TENANT_A) == items
    # M9 sets the run's retention when it ends; the output follows it like every file of the run.
    touched = await harness.set_owner_expiry(TENANT_A, owner, harness.now() + timedelta(days=7))
    assert touched == 1
    assert (await harness.get(stored.id, tenant=TENANT_A)).expires_at is not None
    await harness.sweep_tenant(TENANT_A)
    assert (await harness.get(stored.id, tenant=TENANT_A)).state == "stored"
    await harness.advance(timedelta(days=7, seconds=1))
    await harness.sweep_tenant(TENANT_A)
    assert (await harness.get(stored.id, tenant=TENANT_A)).state == "tombstoned"


# --- bounds and integrity ----------------------------------------------------------------------


async def test_intake_job_store_stops_reading_past_its_cap(harness: RealFilesHarness) -> None:
    trigger = new_id("trg")
    job = await _bound_job(harness, TENANT_A, "email_firing", trigger)
    mib = b"\0" * (1024 * 1024)
    read = 0

    async def message(total_mib: int) -> AsyncIterator[bytes]:
        nonlocal read
        for _ in range(total_mib):
            read += 1
            yield mib

    with pytest.raises(ApiError) as refused:
        await harness.files.store_file(job, _trigger(trigger), "big.bin", "x/y", message(40))
    assert refused.value.code == "file.too_large"
    assert read == service.INTAKE_MAX_BYTES // len(mib) + 1
    assert _rows_of(harness, trigger) == 0
    # The pairing: exactly the cap is taken.
    read = 0
    stored = await harness.files.store_file(
        job, _trigger(trigger), "big.bin", "x/y", message(service.INTAKE_MAX_BYTES // len(mib))
    )
    assert stored.size == service.INTAKE_MAX_BYTES


async def test_store_file_refuses_past_the_file_maximum(
    harness: RealFilesHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(service, "MAX_FILE_BYTES", 8)
    owner = OwnerRef(kind="run", id=await harness.run(TENANT_A))
    with pytest.raises(ApiError) as refused:
        await harness.store(TENANT_A, owner, b"123456789")
    assert refused.value.code == "file.too_large"
    assert (await harness.store(TENANT_A, owner, b"12345678")).size == 8


async def test_whole_read_is_checked_against_the_write_time_digest(
    harness: RealFilesHarness,
) -> None:
    owner = OwnerRef(kind="run", id=await harness.run(TENANT_A))
    tampered = await harness.store(TENANT_A, owner, b"planted output")
    intact = await harness.store(TENANT_A, owner, b"planted output")
    with admin(harness.database) as c:
        c.execute(
            "UPDATE m18_files.files SET digest = %s WHERE id = %s",
            (hashlib.sha256(b"something else").hexdigest(), to_uuid(tampered.id, "fil")),
        )
    with pytest.raises(ApiError) as refused:
        await harness.read(tampered.id, tenant=TENANT_A)
    assert refused.value.code == "file.integrity_failed"
    assert await harness.read(intact.id, tenant=TENANT_A) == b"planted output"


async def test_files_wall_gives_the_whole_tenant_to_the_sweep_job_only(
    harness: RealFilesHarness,
) -> None:
    """Review round 1: a plain job is not enough. An event job's credential (as
    ``oaf.dequeue_event_job`` mints it) reads no file and writes none, as the worker and as the
    API; the sweep job's (as ``oaf.dequeue_job()`` mints it for a ``file_sweep`` row) reads and
    writes the whole tenant."""
    owner = OwnerRef(kind="run", id=await harness.run(TENANT_A))
    stored = await harness.store(TENANT_A, owner, b"planted")
    worker = create_engine(harness.vault.install.url("oaf_worker", harness.database))
    select = "SELECT id FROM m18_files.files"
    rename = "UPDATE m18_files.files SET name = 'planted' WHERE id = :id"
    insert = (
        "INSERT INTO m18_files.files (id, tenant_id, owner_kind, owner_id, name, content_type, "
        "max_size) VALUES (gen_random_uuid(), oaf.current_tenant(), 'run', :o, 'p', "
        "'text/plain', 1)"
    )
    try:
        event = await harness.dequeued_job(TENANT_A, "event")
        assert await harness._as(worker, event, select, None) == []
        assert await harness._as(harness.engine, event, select, None) == []
        assert await harness._as(harness.engine, event, rename, {"id": stored.id}) == 0
        with pytest.raises(DbRefused, match="row-level security"):
            await harness._as(harness.engine, event, insert, {"o": owner.id})

        sweep = await harness.dequeued_job(TENANT_A, "file_sweep")
        assert await harness._as(worker, sweep, select, None) == [stored.id]
        assert await harness._as(harness.engine, sweep, rename, {"id": stored.id}) == 1
        assert await harness._as(harness.engine, sweep, insert, {"o": owner.id}) == 1
    finally:
        await worker.dispose()


async def test_a_range_covering_the_whole_file_is_checked_against_the_digest(
    harness: RealFilesHarness,
) -> None:
    """Review round 1: a range from the first byte to the last (or past it) is a whole read."""
    owner = OwnerRef(kind="run", id=await harness.run(TENANT_A))
    data = b"planted output"
    tampered = await harness.store(TENANT_A, owner, data)
    with admin(harness.database) as c:
        c.execute(
            "UPDATE m18_files.files SET digest = %s WHERE id = %s",
            (hashlib.sha256(b"something else").hexdigest(), to_uuid(tampered.id, "fil")),
        )
    ctx = await harness.context(TENANT_A, "session", "admin")

    async def read(byte_range: tuple[int, int]) -> bytes:
        stream = harness.files.open_file(ctx, tampered.id, byte_range)
        return b"".join([chunk async for chunk in stream])

    for whole in ((0, len(data) - 1), (0, len(data) + 100)):
        with pytest.raises(ApiError) as refused:
            await read(whole)
        assert refused.value.code == "file.integrity_failed", whole
    # A part of the file is the cipher's to check, and is served.
    assert await read((1, len(data) - 1)) == data[1:]
    assert await read((0, 3)) == data[:4]


# --- the same call over the listener's adapter (oaf-kernel#213, oaf-api#513) ------------------


async def _over_listener(
    harness: RealFilesHarness, ctx: TenantContext, trigger: str, data: bytes = ATTACHMENT
) -> FileMeta:
    adapter = FilesInternal(harness.files, packages=None, objects=None)  # type: ignore[arg-type]
    token = current_tenant_context.set(ctx)
    try:
        return await adapter.store_file(
            StoreIntakeFile(
                trigger_id=trigger,
                name="invoice.pdf",
                content_type="application/pdf",
                data=base64.b64encode(data),
            )
        )
    finally:
        current_tenant_context.reset(token)


async def test_store_file_over_the_listener_is_the_intake_jobs_for_its_own_trigger(
    harness: RealFilesHarness,
) -> None:
    """``FilesInternalV1.store_file``: the intake job stores for its own trigger; every refusal
    of the in-process call is the declaration's ``auth.forbidden``, beside the admitted twin."""
    trigger = new_id("trg")
    job = await _bound_job(harness, TENANT_A, "email_firing", trigger)
    stored = await _over_listener(harness, job, trigger)
    assert (stored.owner, stored.state) == (_trigger(trigger), "stored")

    other = new_id("trg")
    webhook = await _bound_job(harness, TENANT_A, "webhook_firing", trigger)
    for ctx, named in ((job, other), (webhook, trigger)):
        with pytest.raises(ApiError) as refused:
            await _over_listener(harness, ctx, named)
        assert (refused.value.code, refused.value.status) == ("auth.forbidden", 403)
    assert _rows_of(harness, other) == 0


async def test_store_file_over_the_listener_refuses_past_the_intake_cap(
    harness: RealFilesHarness,
) -> None:
    trigger = new_id("trg")
    job = await _bound_job(harness, TENANT_A, "email_firing", trigger)
    with pytest.raises(ApiError) as refused:
        await _over_listener(harness, job, trigger, b"x" * (INTAKE_FILE_MAX_BYTES + 1))
    assert refused.value.code == "file.too_large"
