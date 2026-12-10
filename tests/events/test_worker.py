# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The module event worker end to end (oaf-api#14): M2's outbox, the event job, M13's email.

Everything is the production code over a real database: M2's restore writes
``tenancy.buyer.restored``; the worker reads it through A76 as ``oaf_worker``, queues the job
through A77, dequeues it with ``oaf.dequeue_event_job`` and calls M1 and M13 on the real internal
listener under the job credential; the messages are read back from M13's queue.
"""

import asyncio
import hashlib
import re
import uuid
from datetime import timedelta
from typing import Any

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.ids import to_uuid
from sqlalchemy import text

from oaf_api.events import worker as worker_module
from oaf_api.m13_observability.consumers import BUYER_RESTORED
from oaf_api.m18_files.purge import PurgeHealthReader
from tests.events.conftest import WORKER_TOKEN, World

_PLACEHOLDER = re.compile(r"\{[a-z_]+\}")

pytestmark = pytest.mark.usefixtures("install")


async def test_buyer_restored_emails_publisher_admins_once(world: World) -> None:
    await world.publisher_deletes_buyer()
    await world.buyer_owner_restores()
    assert await world.worker.drain() == 1
    assert await world.worker.drain() == 0  # a second pass sends nothing
    sent = world.email_outbox(template="buyer_restored")
    assert {m.to for m in sent} == world.publisher_owner_and_admin_emails()
    assert len(sent) == len({m.to for m in sent})
    # In the member's own language; the builder and the buyer's own owner are not told.
    assert {m.to: m.language for m in sent}[world.spanish] == "es"
    assert {m.language for m in sent if m.to != world.spanish} == {"en"}
    assert not world.others & {m.to for m in sent}
    # One job, for the one matching event: the creation, deletion and restore events before it
    # queued nothing, and the job is done.
    assert world.event_jobs() == [("done", 1, None)]


async def test_buyer_restored_names_the_buyer_and_leaves_no_placeholder(world: World) -> None:
    """The publisher is told which buyer came back, by name and id, in each language, and the
    body holds no placeholder left unfilled (glue PR #298's exit run found both missing)."""
    world.rename_buyer("Acme Logistics")
    await world.publisher_deletes_buyer()
    await world.buyer_owner_restores()
    assert await world.worker.drain() == 1
    bodies = world.email_bodies(template="buyer_restored")
    assert set(bodies) == world.publisher_owner_and_admin_emails()
    assert {lang for lang, _ in bodies.values()} == {"en", "es"}
    for to, (language, body) in bodies.items():
        assert "Acme Logistics" in body, (to, language)
        assert world.buyer in body, (to, language)
        assert _PLACEHOLDER.findall(body) == [], (to, language, body)
        # Addressed to the publisher about its buyer, not to the restored workspace.
        subject = body.splitlines()[0]
        assert ("buyers" in subject) if language == "en" else ("compradores" in subject), body


async def test_a_buyer_name_with_line_breaks_stays_on_one_line_in_the_body(world: World) -> None:
    """The name is the buyer owner's free text: a line break in it must not forge a line of the
    mail, such as a link the template never had."""
    world.rename_buyer("Acme\r\nSubject: urgent\n\nhttps://evil.example/x")
    await world.publisher_deletes_buyer()
    await world.buyer_owner_restores()
    assert await world.worker.drain() == 1
    bodies = world.email_bodies(template="buyer_restored")
    assert bodies
    for _, body in bodies.values():
        flat = "Acme Subject: urgent https://evil.example/x"
        assert flat in body, body
        assert not any(line.startswith("https://") for line in body.splitlines()), body
        assert sum(line.startswith("Subject:") for line in body.splitlines()) == 1, body


async def test_a_support_request_mails_the_buyers_owners_and_admins_once(world: World) -> None:
    """The publisher asks the buyer for support access: the worker runs one job in the buyer,
    which queues one ``support_grant_requested`` mail to each of the buyer's owners and admins and
    to nobody else -- not the buyer's builder, and not the publisher's own people."""
    h = world.h
    admin = await h.member(world.buyer, "admin")
    builder = await h.member(world.buyer, "builder")
    expected = {await world.buyer_owner_email(), await h.email_of(admin.actor.id)}
    await h.tenancy.request(
        world.publisher_owner, world.buyer, ["definitions.read"], timedelta(hours=24), "ticket"
    )
    assert await world.worker.drain() == 1
    assert await world.worker.drain() == 0  # a second pass sends nothing
    sent = world.email_outbox(template="support_grant_requested")
    assert sorted(m.to for m in sent) == sorted(expected)
    assert await h.email_of(builder.actor.id) not in {m.to for m in sent}
    assert not world.publisher_owner_and_admin_emails() & {m.to for m in sent}
    assert world.event_jobs() == [("done", 1, None)]
    # The body is whole: the template takes no placeholder and none is left standing.
    for _language, body in world.email_bodies(template="support_grant_requested").values():
        assert not _PLACEHOLDER.search(body)


def _restored_event(world: World) -> uuid.UUID:
    row = world.su.execute(
        "SELECT id FROM m02_tenancy.outbox WHERE type = 'tenancy.buyer.restored'"
    ).fetchone()
    assert row is not None
    return uuid.UUID(str(row[0]))


def _credential(world: World, tenant: uuid.UUID, kind: str) -> str:
    """A live credential of ``kind`` in ``tenant``; its hash."""
    hashed = hashlib.sha256(f"{kind}-{tenant}".encode()).hexdigest()
    world.su.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at) "
        "VALUES (%s, %s, %s, now() + interval '15 minutes')",
        (hashed, tenant, kind),
    )
    world.su.commit()
    return hashed


def _ask_restored_buyer(
    world: World, hashed: str, tenant: uuid.UUID, event: uuid.UUID
) -> list[tuple[object, ...]] | str:
    """``m02_tenancy.restored_buyer`` as ``oaf_worker`` under ``hashed``; rows, or the SQLSTATE."""
    with psycopg.connect(world.h.install.url("oaf_worker", world.h.database)) as conn:
        try:
            conn.execute(
                "SELECT set_config('app.credential_hash', %s, true), "
                "set_config('app.tenant_id', %s, true)",
                (hashed, str(tenant)),
            )
            return conn.execute(
                "SELECT buyer_id, buyer_name FROM m02_tenancy.restored_buyer(%s)", (event,)
            ).fetchall()
        except psycopg.Error as exc:
            return f"refused {exc.sqlstate}"


async def test_restored_buyer_answers_only_the_publishers_own_job_for_its_own_event(
    world: World,
) -> None:
    await world.publisher_deletes_buyer()
    await world.buyer_owner_restores()
    event = _restored_event(world)
    publisher = to_uuid(world.publisher, "ten")
    buyer = to_uuid(world.buyer, "ten")
    rival = to_uuid(await world.h.seed_tenant("Rival", is_publisher=True), "ten")
    job = _credential(world, publisher, "job")
    assert _ask_restored_buyer(world, job, publisher, event) == [(buyer, "Acme")]
    # Another tenant's job: the event is not in its outbox.
    assert _ask_restored_buyer(world, _credential(world, rival, "job"), rival, event) == []
    # The buyer's own job: the event is the publisher's, not the buyer's.
    assert _ask_restored_buyer(world, _credential(world, buyer, "job"), buyer, event) == []
    # An event of another type in the publisher's outbox, even one carrying the same payload,
    # and an unknown id.
    other = world.su.execute(
        "INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
        "VALUES (gen_random_uuid(), %s, 'tenancy.tenant.restored', 'session', %s, "
        "jsonb_build_object('buyer_id', %s::uuid)) RETURNING id",
        (publisher, str(buyer), buyer),
    ).fetchone()
    world.su.commit()
    assert other is not None
    assert _ask_restored_buyer(world, job, publisher, other[0]) == []
    assert _ask_restored_buyer(world, job, publisher, uuid.uuid4()) == []
    # A restored event in another tenant's outbox, even one naming the publisher's own buyer: the
    # event id is not a capability, the outbox it is in is.
    foreign = world.su.execute(
        "INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
        "VALUES (gen_random_uuid(), %s, 'tenancy.buyer.restored', 'session', %s, "
        "jsonb_build_object('buyer_id', %s::uuid)) RETURNING id",
        (rival, str(buyer), buyer),
    ).fetchone()
    world.su.commit()
    assert foreign is not None
    assert _ask_restored_buyer(world, job, publisher, foreign[0]) == []
    # A payload naming a tenant that is not the publisher's child answers nothing.
    world.su.execute(
        "UPDATE oaf.tenant_links SET parent_id = %s WHERE tenant_id = %s", (rival, buyer)
    )
    world.su.commit()
    assert _ask_restored_buyer(world, job, publisher, event) == []


@pytest.mark.parametrize("kind", ["session", "api_key", "run", "delegation"])
async def test_restored_buyer_refuses_every_kind_but_job(world: World, kind: str) -> None:
    await world.publisher_deletes_buyer()
    await world.buyer_owner_restores()
    event = _restored_event(world)
    publisher = to_uuid(world.publisher, "ten")
    hashed = _credential(world, publisher, kind)
    assert _ask_restored_buyer(world, hashed, publisher, event) == "refused 42501"
    # And with no credential at all.
    assert _ask_restored_buyer(world, "", publisher, event) == "refused 42501"


async def test_worker_reads_outbox_only_through_reader_definer(world: World) -> None:
    """``oaf_worker`` can read no outbox table and holds nothing on ``oaf.jobs``: the reader and
    enqueue definers and the event-job definers are its only way in (R38). ``INSERT`` on an outbox
    is a writer's grant (M13's own events), not a read, so it is not what this measures."""
    rows = world.su.execute(
        "SELECT n.nspname || '.' || c.relname, "
        "  has_table_privilege('oaf_worker', c.oid, CASE WHEN c.relname = 'jobs' "
        "    THEN 'SELECT, INSERT, UPDATE, DELETE' ELSE 'SELECT, UPDATE, DELETE' END), "
        "  has_any_column_privilege('oaf_worker', c.oid, CASE WHEN c.relname = 'jobs' "
        "    THEN 'SELECT, INSERT, UPDATE' ELSE 'SELECT, UPDATE' END) "
        "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE c.relkind IN ('r', 'p') AND (c.relname = 'outbox' OR "
        "  (n.nspname = 'oaf' AND c.relname = 'jobs'))"
    ).fetchall()
    assert {r[0] for r in rows} >= {
        "m01_identity.outbox",
        "m02_tenancy.outbox",
        "m13_observability.outbox",
        "oaf.jobs",
    }
    assert [r[0] for r in rows if r[1] or r[2]] == []
    # And the worker still delivers, so the definers are enough on their own.
    await world.publisher_deletes_buyer()
    await world.buyer_owner_restores()
    assert await world.worker.drain() == 1
    assert world.email_outbox(template="buyer_restored")


async def test_failed_handler_leaves_job_for_retry(world: World) -> None:
    """The listener refuses the worker (its service identity gone): the job goes back to the queue
    with a back-off and nothing is sent. Once the identity is back and the back-off has passed, the
    retry sends each message once."""
    token_hash = hashlib.sha256(WORKER_TOKEN.encode()).hexdigest()
    world.su.execute("DELETE FROM oaf.service_identities WHERE token_hash = %s", (token_hash,))
    world.su.commit()
    await world.publisher_deletes_buyer()
    await world.buyer_owner_restores()
    assert await world.worker.drain() == 1
    [(state, attempts, not_before)] = world.event_jobs()
    assert (state, attempts) == ("queued", 1)
    assert not_before is not None
    assert world.email_outbox(template="buyer_restored") == []
    # Not due yet: a drain inside the back-off takes nothing.
    assert await world.worker.drain() == 0

    world.su.execute(
        "INSERT INTO oaf.service_identities (service, token_hash) VALUES ('worker', %s)",
        (token_hash,),
    )
    world.su.execute("UPDATE oaf.jobs SET not_before = now() - interval '1 second'")
    world.su.commit()
    assert await world.worker.drain() == 1
    sent = world.email_outbox(template="buyer_restored")
    assert {m.to for m in sent} == world.publisher_owner_and_admin_emails()
    assert len(sent) == len({m.to for m in sent})
    assert world.event_jobs() == [("done", 2, None)]


async def test_a_retry_after_a_partial_send_does_not_mail_twice(world: World) -> None:
    """The job dies after its messages were queued and before it was finished. Its lease runs out,
    the next dequeue takes it under a new credential, and the internal calls replay rather than
    queue again: the job credential's actor is the job, so the idempotency keys match."""
    await world.publisher_deletes_buyer()
    await world.buyer_owner_restores()
    dispatch = world.worker._dispatch  # noqa: SLF001
    original = dispatch._handlers[BUYER_RESTORED]  # noqa: SLF001

    async def send_then_die(ctx: TenantContext, event_id: uuid.UUID) -> object:
        # The messages are queued for real; then the credential is revoked, so the finish is
        # refused and the job stays taken, as a worker killed between the two would leave it.
        result = await original(ctx, event_id)
        world.su.execute("UPDATE oaf.credentials SET revoked = true WHERE kind = 'job'")
        world.su.commit()
        return result

    dispatch._handlers[BUYER_RESTORED] = send_then_die  # noqa: SLF001
    try:
        assert await world.worker.drain() == 1
    finally:
        dispatch._handlers[BUYER_RESTORED] = original  # noqa: SLF001
    first = world.email_outbox(template="buyer_restored")
    assert {m.to for m in first} == world.publisher_owner_and_admin_emails()
    [(state, attempts, _)] = world.event_jobs()
    assert (state, attempts) == ("taken", 1)
    # Inside the lease nobody takes it; after it, the next drain does, and sends nothing new.
    assert await world.worker.drain() == 0
    # Past the lease and the first attempt's back-off (5 s).
    world.su.execute("UPDATE oaf.jobs SET lease_until = now() - interval '6 seconds'")
    world.su.commit()
    assert await world.worker.drain() == 1
    assert world.email_outbox(template="buyer_restored") == first
    assert world.event_jobs() == [("done", 2, None)]


async def test_a_handler_that_never_returns_is_a_failed_attempt(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A hung handler meets the deadline, the job goes back to the queue with its back-off, and
    the worker is free for the next job rather than blocked for good."""
    monkeypatch.setattr(worker_module, "HANDLER_DEADLINE_SECONDS", 0.2)
    await world.publisher_deletes_buyer()
    await world.buyer_owner_restores()
    dispatch = world.worker._dispatch  # noqa: SLF001
    original = dispatch._handlers[BUYER_RESTORED]  # noqa: SLF001

    async def hang(ctx: TenantContext, event_id: uuid.UUID) -> object:
        await asyncio.Event().wait()
        return None

    dispatch._handlers[BUYER_RESTORED] = hang  # noqa: SLF001
    try:
        assert await asyncio.wait_for(world.worker.drain(), timeout=30) == 1
    finally:
        dispatch._handlers[BUYER_RESTORED] = original  # noqa: SLF001
    [(state, attempts, not_before)] = world.event_jobs()
    assert (state, attempts) == ("queued", 1)
    assert not_before is not None
    assert world.email_outbox(template="buyer_restored") == []


# --- phase 2's consumers (oaf-api#37) -------------------------------------------------------------


class _PlantedEmitter:
    """An emitter whose reader is not in this database yet: M9's ``read_run_events`` and M11's
    ``read_outbox`` are their own repositories'. Its rows are planted here with the subject id the
    ruling has the reader return; each event's row is a real row of M13's own outbox in the
    publisher's tenant, so the job is queued by a real A77 (M13's) and runs under a real job
    credential of that tenant. Only the reader is a stand-in."""

    def __init__(self, name: str, world: World) -> None:
        self.name = name
        self._world = world
        self._rows: list[tuple[int, uuid.UUID, str, str | None]] = []

    def plant(self, event_type: str, subject: str | None) -> uuid.UUID:
        row = self._world.su.execute(
            "INSERT INTO m13_observability.outbox (tenant_id, type, actor_kind, actor_id, payload) "
            "VALUES (%s, 'observability.planted.event', 'system', 'planted', '{}') RETURNING id",
            (to_uuid(self._world.publisher, "ten"),),
        ).fetchone()
        self._world.su.commit()
        assert row is not None
        self._rows.append((len(self._rows) + 1, row[0], event_type, subject))
        return uuid.UUID(str(row[0]))

    async def read(
        self, conn: Any, after: int, limit: int
    ) -> list[tuple[int, uuid.UUID, str, str | None]]:
        return [r for r in self._rows if r[0] > after][:limit]

    async def enqueue(self, conn: Any, event_id: uuid.UUID, consumer: str) -> uuid.UUID:
        job = await conn.execute(
            text("SELECT m13_observability.enqueue_event_job(:e, :c)"),
            {"e": event_id, "c": consumer},
        )
        return uuid.UUID(str(job.scalar_one()))


def _rule(world: World, condition: str, roles: list[str]) -> None:
    world.su.execute(
        "INSERT INTO m13_observability.alert_rules (tenant_id, condition, channel, target) "
        "VALUES (%s, %s, 'email', %s)",
        (to_uuid(world.publisher, "ten"), condition, roles),
    )
    world.su.commit()


async def test_watcher_stopped_emails_admins_once_in_their_language(world: World) -> None:
    """The ticket's done-when: one email per admin, each in their language, and a second stop
    of the same watcher inside 24 hours sends none."""
    m11 = _PlantedEmitter("m11_triggers", world)
    worker = world.worker_with(m11)
    _rule(world, "watcher_stopped", ["admin"])
    watcher = "trg_" + "a" * 32
    m11.plant("trigger.watcher.stopped", watcher)
    assert await worker.drain() == 1
    mailed = world.email_outbox(template="alert")
    assert sorted(m.to for m in mailed) == sorted(world.admins)
    assert {m.to: m.language for m in mailed}[world.spanish] == "es"
    assert {m.language for m in mailed if m.to != world.spanish} == {"en"}
    bodies = world.email_bodies(template="alert")
    assert "Un observador se detuvo" in bodies[world.spanish][1]
    assert all(watcher in body for _, body in bodies.values())

    m11.plant("trigger.watcher.stopped", watcher)
    assert await worker.drain() == 1
    assert len(world.email_outbox(template="alert")) == len(mailed)
    assert world.su.execute("SELECT times_raised FROM m13_observability.alerts").fetchall() == [
        (2,)
    ]


async def test_run_failed_raises_workflow_failed_only_for_a_workflow(world: World) -> None:
    """``run.run.failed`` alerts only when ``definition.kind`` is ``workflow``: the reader gives a
    subject for those alone, and a run with none is done, not retried."""
    m09 = _PlantedEmitter("m09_orchestrator", world)
    worker = world.worker_with(m09)
    _rule(world, "workflow_failed", ["owner"])
    m09.plant("run.run.failed", None)  # an agent's run
    m09.plant("run.run.failed", "wf_" + "b" * 32)
    assert await worker.drain() == 2
    alerts = world.su.execute(
        "SELECT condition, subject_kind, subject_id FROM m13_observability.alerts"
    ).fetchall()
    assert alerts == [("workflow_failed", "workflow", "wf_" + "b" * 32)]
    assert [s for s, _, _ in world.event_jobs()] == ["done", "done"]
    assert len(world.email_outbox(template="alert")) == 2  # the publisher's two owners


async def test_stalled_purge_writes_one_installation_entry_and_no_alert(world: World) -> None:
    """M18's installation-stream event: one ``file.tenant_purge.stalled`` entry in the operator
    stream, attributed to the system, naming the event and no tenant; re-polling writes nothing
    more, and no tenant alert is raised."""
    _rule(world, "workflow_failed", ["admin"])
    world.su.execute(
        "INSERT INTO m18_files.tenant_tombstones "
        "(tenant_id, deleted_at, first_claimed_at, attempts, last_error) "
        "VALUES (gen_random_uuid(), now() - interval '3 days', now() - interval '2 days', 5, "
        "'purge not completed')"
    )
    world.su.commit()
    await PurgeHealthReader(world.h.engine).purge_health()
    await world.worker.drain()
    await world.worker.drain()
    rows = world.su.execute(
        "SELECT source, actor_kind, target_kind, target_id, before, after, request_id "
        "FROM m13_observability.installation_audit WHERE action = 'file.tenant_purge.stalled'"
    ).fetchall()
    assert len(rows) == 1
    source, actor_kind, target_kind, target_id, before, after, request_id = rows[0]
    assert (source, actor_kind, target_kind) == ("system", "system", "file_event")
    assert target_id.startswith("evt_") and request_id == target_id
    assert (before, after) == (None, None)
    assert world.su.execute("SELECT count(*) FROM m13_observability.alerts").fetchone() == (0,)


def test_the_worker_subscribes_to_every_alert_emitter(world: World) -> None:
    """M9's and M11's readers are wired in (oaf-orchestrator#51, oaf-triggers#16), and M3's, M4's
    and M5's (oaf-api#472): the production worker subscribes M13's consumers to M2, M3, M4, M5,
    M9, M11 and M18. Only the three phase 3 sources start at the head."""
    subs = world.worker._dispatch.subscriptions  # noqa: SLF001
    assert {s.emitter for s in subs} == {
        "m02_tenancy",
        "m03_vault",
        "m04_providers",
        "m05_tools",
        "m09_orchestrator",
        "m11_triggers",
        "m18_files",
    }
    assert {s.emitter for s in subs if s.from_head} == {"m03_vault", "m04_providers", "m05_tools"}


async def test_an_emitter_without_its_reader_stops_no_other_consumer(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    """This database holds neither M9's nor M11's schema, as an install does before those
    repositories have migrated: their polls fail, are logged by emitter, and M2's mail still goes
    out once."""
    await world.publisher_deletes_buyer()
    await world.buyer_owner_restores()
    with caplog.at_level("WARNING", logger="oaf_api.events.worker"):
        assert await world.worker.drain() == 1
    assert world.email_outbox(template="buyer_restored")
    assert world.event_jobs() == [("done", 1, None)]
    failed = {r.getMessage() for r in caplog.records}
    assert "event worker could not read m09_orchestrator for m13 (ProgrammingError)" in failed
    assert "event worker could not read m11_triggers for m13 (ProgrammingError)" in failed
