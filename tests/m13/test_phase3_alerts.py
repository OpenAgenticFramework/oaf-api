# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Phase 3's alerts and usage by agent, against the real database (oaf-api#54, phase 3 Task 10;
oaf-api#472).

**The alert consumers end to end.** The production worker (``build_worker``) over the
``oaf_worker`` login, M1 and M13 on the real internal listener, real job credentials minted by
each emitter's own ``enqueue_event_job``, and each emitter's **own reader** (M5's, M3's and M4's
A76 as their migrations wrote them, oaf-api#472), which hands the worker the event's subject id
beside its type. Nothing is planted between an outbox row and the email. The rows are written as
each module writes them, and the two ``*_end_to_end`` tests write them through the modules' own
services: M5's ``report_needs_attention`` and M4's ``record_usage``.

**Old events raise nothing.** The three subscriptions start their cursors at the emitter's head
the first time they are polled; the world's setup drain is that first poll, so every row a test
writes afterwards is ahead of it.

**Default rules.** The events world creates its buyer through M2's real path, which writes
``tenancy.tenant.created``, and the world's setup drain runs that job. Its publisher is seeded
straight into M2's table, with no event, so it has no rules until a test writes the event M2's
creation path writes (``created``) and the production worker runs it.

**Usage by agent** runs on the M13 harness: M4's records through the same function the route
uses.
"""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.contracts.m04_providers import ACTIONS as M04_ACTIONS
from oaf_kernel.contracts.m04_providers import SpendLimit, SpendLimits, UsageRecordIn
from oaf_kernel.contracts.m13_observability import AuditFilter
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.pagination import PageParams

from oaf_api.events.dispatch import M03, M04, M05
from oaf_api.m04_providers.egress import KeyTests
from oaf_api.m04_providers.service import PostgresProviders
from oaf_api.m05_tools.service import ACTIONS as M05_ACTIONS
from oaf_api.m05_tools.service import PostgresConnections
from oaf_api.m13_observability.alerts import DEFAULT_CONDITIONS, DEFAULT_TARGET
from oaf_api.m13_observability.audit import PostgresAuditLog
from tests.dbsupport import Install
from tests.events.conftest import World, world
from tests.m04.proxy import FakeEgressProxy
from tests.m05.harness import FakeEgress
from tests.m13.harness import RealObservabilityHarness

__all__ = ["world"]

pytestmark = pytest.mark.usefixtures("install")

PLANT = "PLANT-secret-value-0123456789"


class _Emitters:
    """The three phase 3 emitters' outbox rows, written as each module writes them, read by the
    production worker through each module's own reader."""

    def __init__(self, world: World) -> None:
        self.w = world
        self.worker = world.worker

    def _row(self, sql: str, args: tuple[Any, ...]) -> uuid.UUID:
        row = self.w.su.execute(sql, args).fetchone()
        self.w.su.commit()
        assert row is not None
        return uuid.UUID(str(row[0]))

    def needs_attention(self, tenant: str, connection: str) -> uuid.UUID:
        """M5's ``_mark_needs_attention``: the connection and a reason code. The reason is planted
        with a secret-looking text, which no alert may carry."""
        return self._row(
            "INSERT INTO m05_tools.outbox (tenant_id, type, actor_kind, actor_id, payload) "
            "VALUES (%s, 'tools.connection.needs_attention', 'run', %s, "
            "jsonb_build_object('connection_id', %s::text, 'reason_code', %s::text)) RETURNING id",
            (to_uuid(tenant, "ten"), new_id("run"), connection, PLANT),
        )

    def mint_failed(self, tenant: str, connection: str) -> uuid.UUID:
        """M3's ``_mint_failed``: the handle, the connection, the run and the code."""
        return self._row(
            "INSERT INTO m03_vault.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
            "VALUES (gen_random_uuid(), %s, 'vault.secret.mint_failed', 'run', %s, "
            "jsonb_build_object('secret_id', %s::text, 'connection_id', %s::text, "
            "'run_id', %s::text, 'reason_key', 'vault.connection_needs_attention')) RETURNING id",
            (to_uuid(tenant, "ten"), new_id("run"), new_id("sec"), connection, new_id("run")),
        )

    def spend_passed(self, tenant: str, provider: str) -> uuid.UUID:
        """M4's ``_check_spend_limits``: the provider, the limit, its period, the total and the
        currency."""
        return self._row(
            "INSERT INTO m04_providers.outbox (tenant_id, type, actor_kind, actor_id, payload) "
            "VALUES (%s, 'provider.spend_limit.passed', 'run', %s, "
            "jsonb_build_object('provider_id', %s::text, 'limit', '10.00', 'period', 'month', "
            "'total', '10.42', 'currency', 'USD')) RETURNING id",
            (to_uuid(tenant, "ten"), new_id("run"), provider),
        )


async def created(world: World, tenant: str) -> None:
    """``tenancy.tenant.created`` in M2's outbox, as M2's creation definer writes it, run by the
    production worker: the tenant's default rules, from the real path."""
    world.su.execute(
        "INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload) "
        "VALUES (gen_random_uuid(), %s, 'tenancy.tenant.created', 'session', %s, '{}')",
        (to_uuid(tenant, "ten"), new_id("usr")),
    )
    world.su.commit()
    assert await world.worker.drain() == 1


def _alerts(world: World, tenant: str) -> list[tuple[Any, ...]]:
    return [
        tuple(r)
        for r in world.su.execute(
            "SELECT condition, subject_kind, subject_id, times_raised, delivery_state "
            "FROM m13_observability.alerts WHERE tenant_id = %s ORDER BY condition, subject_id",
            (to_uuid(tenant, "ten"),),
        ).fetchall()
    ]


def _rules(world: World, tenant: str) -> list[tuple[Any, ...]]:
    return [
        tuple(r)
        for r in world.su.execute(
            "SELECT condition, filter, channel, target, enabled FROM m13_observability.alert_rules "
            "WHERE tenant_id = %s ORDER BY condition",
            (to_uuid(tenant, "ten"),),
        ).fetchall()
    ]


_DEFAULTS = sorted(
    (condition, None, "email", list(DEFAULT_TARGET), True) for condition in DEFAULT_CONDITIONS
)


# --- default rules for a new workspace ----------------------------------------------------------


async def test_default_rules_created_for_a_new_tenant(world: World) -> None:
    """A workspace gets one enabled email rule to owners and admins for each of the two
    conditions from M2's ``tenancy.tenant.created``, under its own job credential, and only from
    that event: the buyer, created through M2, has them; the publisher, seeded with no event, has
    none until its event is read. A retried job makes no second copy."""
    assert _rules(world, world.buyer) == _DEFAULTS
    assert _rules(world, world.publisher) == []
    await created(world, world.publisher)
    assert _rules(world, world.publisher) == _DEFAULTS
    assert DEFAULT_CONDITIONS == ("connection_needs_attention", "soft_spend_limit_passed")
    assert DEFAULT_TARGET == ("owner", "admin")
    changed = world.su.execute(
        "SELECT count(*) FROM m13_observability.outbox "
        "WHERE type = 'observability.alert_rule.changed' AND actor_kind = 'job'"
    ).fetchone()
    assert changed == (4,)

    # The publisher's admin deletes the spend rule; then every setup job runs again.
    world.su.execute(
        "DELETE FROM m13_observability.alert_rules WHERE tenant_id = %s "
        "AND condition = 'soft_spend_limit_passed'",
        (to_uuid(world.publisher, "ten"),),
    )
    world.su.execute(
        "UPDATE oaf.jobs SET state = 'queued', not_before = NULL, lease_until = NULL "
        "WHERE kind = 'event'"
    )
    world.su.commit()
    assert await world.worker.drain() > 0
    assert _rules(world, world.buyer) == _DEFAULTS  # no second copy
    # The retry restores the rule the tenant lacked: the check is "has a rule for it", and a
    # deleted rule is a rule it no longer has. That is the job's own retry window only; a
    # tenant's later deletion is never revisited, because the event is not read again.
    assert _rules(world, world.publisher) == _DEFAULTS


# --- connection_needs_attention -----------------------------------------------------------------


async def test_connection_needs_attention_alert_sent_once_for_one_failure(world: World) -> None:
    """One revoked grant writes M5's ``tools.connection.needs_attention`` and M3's
    ``vault.secret.mint_failed`` for the same connection: two jobs, one alert counted twice, and
    one message to each of the publisher's owners and admins under the default rule, each in
    their own language. Nobody else is mailed. Another connection's failure is its own alert."""
    await created(world, world.publisher)
    em = _Emitters(world)
    connection, other = new_id("conn"), new_id("conn")
    em.needs_attention(world.publisher, connection)
    em.mint_failed(world.publisher, connection)
    assert await em.worker.drain() == 2
    # The publisher's ``tenancy.tenant.created`` job, then the failure's two, each done once.
    assert world.event_jobs() == [("done", 1, None)] * 3
    assert _alerts(world, world.publisher) == [
        ("connection_needs_attention", "connection", connection, 2, "delivered")
    ]
    mailed = world.email_outbox(template="alert")
    assert sorted(m.to for m in mailed) == sorted(world.publisher_owner_and_admin_emails())
    assert {m.to: m.language for m in mailed}[world.spanish] == "es"
    assert not {m.to for m in mailed} & world.others

    em.mint_failed(world.publisher, other)
    assert await em.worker.drain() == 1
    assert [a[2] for a in _alerts(world, world.publisher)] == sorted([connection, other])
    assert len(world.email_outbox(template="alert")) == 2 * len(mailed)


async def test_alert_raised_for_each_condition(world: World) -> None:
    """The two phase 3 conditions from their own emitters, each on its own subject kind: a
    connection from M5, a provider from M4. Each condition's rule matches its own events only."""
    await created(world, world.publisher)
    em = _Emitters(world)
    connection, provider = new_id("conn"), new_id("prv")
    em.needs_attention(world.publisher, connection)
    em.spend_passed(world.publisher, provider)
    assert await em.worker.drain() == 2
    assert _alerts(world, world.publisher) == [
        ("connection_needs_attention", "connection", connection, 1, "delivered"),
        ("soft_spend_limit_passed", "provider", provider, 1, "delivered"),
    ]
    rules = dict(
        world.su.execute(
            "SELECT a.condition, r.condition FROM m13_observability.alerts a "
            "JOIN m13_observability.alert_rules r ON r.tenant_id = a.tenant_id AND r.id = a.rule_id"
        ).fetchall()
    )
    assert rules == {c: c for c in DEFAULT_CONDITIONS}
    # Two alerts to the Spanish admin: both conditions reach them in Spanish, one message each.
    sent_es = world.su.execute(
        "SELECT body FROM m13_observability.outgoing_email WHERE template = 'alert' "
        "AND to_address = %s",
        (world.spanish,),
    ).fetchall()
    texts = " ".join(r[0] for r in sent_es)
    assert "Una conexión necesita atención" in texts and "Se superó un límite de gasto" in texts
    assert connection in texts and provider in texts


async def test_alert_carries_no_secret_and_no_other_tenants_data(world: World) -> None:
    """The buyer's failure alerts the buyer's owner and only them; the publisher's alert names
    the publisher's connection only. No message, alert row or M13 event carries anything from an
    event's payload: the planted reason text, the secret handle, the run."""
    await created(world, world.publisher)
    em = _Emitters(world)
    mine, theirs = new_id("conn"), new_id("conn")
    em.needs_attention(world.publisher, mine)
    em.needs_attention(world.buyer, theirs)
    em.mint_failed(world.buyer, theirs)
    assert await em.worker.drain() == 3
    assert [a[2] for a in _alerts(world, world.publisher)] == [mine]
    assert [(a[2], a[3]) for a in _alerts(world, world.buyer)] == [(theirs, 2)]

    rows = world.su.execute(
        "SELECT to_address, body FROM m13_observability.outgoing_email WHERE template = 'alert'"
    ).fetchall()
    publishers = world.publisher_owner_and_admin_emails()
    for to, body in rows:
        assert PLANT not in body
        if to in publishers:
            assert mine in body and theirs not in body
        else:
            assert theirs in body and mine not in body
    # The buyer has one owner, outside the publisher's members.
    assert len([to for to, _ in rows if to not in publishers]) == 1
    stored = world.su.execute(
        "SELECT payload::text FROM m13_observability.outbox "
        "WHERE type = 'observability.alert.raised'"
    ).fetchall()
    assert stored and not any(PLANT in r[0] or "sec_" in r[0] for r in stored)


def _cursors(world: World) -> dict[str, int]:
    return {
        str(r[0]): int(r[1])
        for r in world.su.execute(
            "SELECT emitter, cursor FROM m13_observability.event_cursors "
            "WHERE consumer = 'm13' AND emitter = ANY(%s)",
            ([M03, M04, M05],),
        ).fetchall()
    }


async def test_events_from_before_the_subscription_raise_nothing(world: World) -> None:
    """An installation upgraded to this release: M3, M4 and M5 already hold events that meet each
    condition, and the worker has never read those emitters. Its first poll starts each cursor at
    the head, so the old events queue no job and raise no alert; an event written after that poll
    alerts. The world's setup drain already polled, so the three cursors are removed first, which
    is the state of a database before the upgrade."""
    await created(world, world.publisher)
    assert set(_cursors(world)) == {M03, M04, M05}
    world.su.execute(
        "DELETE FROM m13_observability.event_cursors WHERE consumer = 'm13' AND emitter = ANY(%s)",
        ([M03, M04, M05],),
    )
    world.su.commit()
    em = _Emitters(world)
    old_connection, old_provider = new_id("conn"), new_id("prv")
    em.needs_attention(world.publisher, old_connection)
    em.mint_failed(world.publisher, old_connection)
    em.spend_passed(world.publisher, old_provider)

    assert await world.worker.drain() == 0
    assert world.event_jobs() == [("done", 1, None)]  # the publisher's created job alone
    assert _alerts(world, world.publisher) == []
    assert world.email_outbox(template="alert") == []
    heads = _cursors(world)
    assert set(heads) == {M03, M04, M05} and all(c > 0 for c in heads.values())

    connection, provider = new_id("conn"), new_id("prv")
    em.needs_attention(world.publisher, connection)
    em.spend_passed(world.publisher, provider)
    assert await world.worker.drain() == 2
    assert _alerts(world, world.publisher) == [
        ("connection_needs_attention", "connection", connection, 1, "delivered"),
        ("soft_spend_limit_passed", "provider", provider, 1, "delivered"),
    ]
    # A cursor that exists is never moved back to the head, nor past an event not yet read.
    assert all(_cursors(world)[e] >= heads[e] for e in heads)


async def test_connection_going_needs_attention_mails_one_alert_end_to_end(world: World) -> None:
    """M5's own ``report_needs_attention`` marks the buyer's connection, which writes
    ``tools.connection.needs_attention``; the production worker reads it through M5's reader and
    mails exactly one alert, to the buyer's one owner, naming the connection. A second report on
    a connection already marked writes no event and mails nothing more."""
    h = world.h
    h.m01.registry.declare(M05_ACTIONS)
    connections = PostgresConnections(
        h.engine,
        h.m03.real,
        PostgresAuditLog(h.engine, h.m01.authorizer),
        h.m01.authorizer,
        secret_use=h.m03.real.for_module("M5"),
        egress=FakeEgress(),
    )
    row, app = uuid.uuid4(), uuid.uuid4()
    # The tenant's app it was consented through, recorded by id (oaf-api#43), as ``seed_m05``.
    world.su.execute(
        "INSERT INTO m05_tools.oauth_apps (id, tenant_id, provider, client_id, client_secret_id, "
        "created_by) VALUES (%s, %s, 'github', 'client', %s, 'usr_x')",
        (app, to_uuid(world.buyer, "ten"), uuid.uuid4()),
    )
    world.su.execute(
        "INSERT INTO m05_tools.connections (id, tenant_id, name, kind, secret_id, oauth_app, "
        "oauth_app_id, created_by) VALUES (%s, %s, 'gh', 'github_oauth', %s, 'tenant', %s, "
        "'usr_x')",
        (row, to_uuid(world.buyer, "ten"), uuid.uuid4(), app),
    )
    world.su.commit()
    connection = from_uuid(row, "conn")
    owner = await world.buyer_owner_session()

    await connections.report_needs_attention(owner, connection, "revoked")
    assert await world.worker.drain() == 1
    assert _alerts(world, world.buyer) == [
        ("connection_needs_attention", "connection", connection, 1, "delivered")
    ]
    bodies = world.email_bodies(template="alert")
    assert list(bodies) == [await world.buyer_owner_email()]
    assert connection in next(iter(bodies.values()))[1]

    await connections.report_needs_attention(owner, connection, "refresh_failed")
    assert await world.worker.drain() == 0
    assert len(world.email_outbox(template="alert")) == 1


async def test_soft_spend_crossing_mails_one_alert_end_to_end(world: World) -> None:
    """M4's own ``record_usage`` takes the buyer's total past its day limit, which writes
    ``provider.spend_limit.passed`` naming the provider of that call; the production worker reads
    it through M4's reader and mails exactly one alert, to the buyer's one owner, naming the
    provider and none of the event's amounts. More calls in the same period mail nothing more."""
    h = world.h
    h.m01.registry.declare(M04_ACTIONS)
    providers = PostgresProviders(
        h.engine,
        h.m03.real.for_module("M4"),
        PostgresAuditLog(h.engine, h.m01.authorizer),
        h.m01.authorizer,
        KeyTests(FakeEgressProxy()),
    )
    tenant = to_uuid(world.buyer, "ten")
    row = uuid.uuid4()
    world.su.execute(
        "INSERT INTO m04_providers.providers (id, tenant_id, kind, protocol, name, created_by) "
        "VALUES (%s, %s, 'openai', 'openai_chat', 'main', 'usr_x')",
        (row, tenant),
    )
    world.su.execute(
        "INSERT INTO m04_providers.models (tenant_id, provider_id, model_name, ordinal, "
        "capabilities, price_per_input_token, price_per_output_token) "
        "VALUES (%s, %s, 'gpt-test', 0, '[]', 0.25, 0.5)",
        (tenant, row),
    )
    world.su.commit()
    provider = from_uuid(row, "prv")
    owner = await world.buyer_owner_session()
    await providers.set_spend_limits(
        owner, SpendLimits(limits=[SpendLimit(period="day", amount=Decimal("300"), currency="USD")])
    )
    run = await h.context(world.buyer, "run")

    async def call(n: int) -> None:
        await providers.record_usage(
            run,
            UsageRecordIn(
                call_id=f"call-{n}",
                run_id=new_id("run"),
                version_ref=new_id("agv"),
                provider_id=provider,
                requested_model="gpt-test",
                answered_model="gpt-test",
                input_tokens=1000,
                output_tokens=10,
                cached_tokens=None,
                latency_ms=5,
                status="ok",
            ),
        )

    await call(1)  # 255.00: under the limit
    assert await world.worker.drain() == 0
    await call(2)  # 510.00: past it
    await call(3)  # still past it, in the same day: no second event
    assert await world.worker.drain() == 1
    assert _alerts(world, world.buyer) == [
        ("soft_spend_limit_passed", "provider", provider, 1, "delivered")
    ]
    bodies = world.email_bodies(template="alert")
    assert list(bodies) == [await world.buyer_owner_email()]
    body = next(iter(bodies.values()))[1]
    assert provider in body
    assert "510.00" not in body and "USD" not in body


# --- usage by agent and the run credential's audit read ------------------------------------------


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealObservabilityHarness]:
    h = RealObservabilityHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def test_usage_by_agent_lists_agent_versions_only(
    harness: RealObservabilityHarness,
) -> None:
    """``group_by=agent`` holds the agent runs' trusted refs and nothing else; ``workflow`` no
    longer lists an agent's version. The box's label, the same on every call, is no key."""
    ctx = await harness.context("a", "session", "admin")
    agent_v1 = await harness.seed_usage(
        ctx, version="v1", label_agent_version="box", input_tokens=3, kind="agent"
    )
    agent_v2 = await harness.seed_usage(
        ctx, version="v2", label_agent_version="box", input_tokens=4, kind="agent"
    )
    flow = await harness.seed_usage(ctx, version="f", label_agent_version="box", input_tokens=5)
    by_agent = {r["key"]: r["input_tokens"] for r in await harness.get_usage(ctx, "agent")}
    assert by_agent == {agent_v1: 3, agent_v2: 4}
    assert all(k.startswith("agent:agt_") for k in by_agent)
    by_workflow = {r["key"]: r["input_tokens"] for r in await harness.get_usage(ctx, "workflow")}
    assert by_workflow == {flow: 5}
    # Every call is still counted where totals are read.
    [provider] = await harness.get_usage(ctx, "provider")
    assert provider["input_tokens"] == 12


def _entry(ctx: Any, request_id: str) -> AuditEntry:
    return AuditEntry(
        tenant_id=ctx.tenant_id,
        actor=ctx.actor,
        source=ctx.source,
        action="agent.updated",
        target_kind="agent",
        target_id=new_id("agt"),
        before=None,
        after=None,
        at=datetime.now(UTC),
        request_id=request_id,
    )


async def test_run_credential_filters_narrow_and_never_widen(
    harness: RealObservabilityHarness,
) -> None:
    """A run naming another actor, or another run's request id, sees nothing; its own entry under
    its own request id is all it ever reads, and with no request id it is refused."""
    run = await harness.context("a", "run")
    admin = await harness.context("a", "session", "admin")
    mine = _entry(run, run.request_id)
    await harness.audit.record_audit(run, mine)
    await harness.audit.record_audit(admin, _entry(admin, run.request_id))

    def by(**kw: Any) -> AuditFilter:
        return AuditFilter(request_id=run.request_id, **kw)

    own = (await harness.audit.query_audit(run, by(), PageParams())).items
    assert [r.entry.target_id for r in own] == [mine.target_id]
    as_admin = await harness.audit.query_audit(run, by(actor_id=admin.actor.id), PageParams())
    assert as_admin.items == []
    with pytest.raises(ApiError) as refused:
        await harness.audit.query_audit(run, AuditFilter(actor_id=run.actor.id), PageParams())
    assert refused.value.code == "audit.request_id_required"


async def _assistant_run(harness: RealObservabilityHarness, user: Any) -> Any:
    """A run credential acting for ``user`` (R12), with the scope M9 records for the meta
    assistant's run: M1 resolves its actor to that user, with source ``assistant``."""
    m01 = harness.m01
    run = uuid.uuid4()
    m01.su.execute(
        "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
        "on_behalf_of_user_id, allowed_operations) VALUES (%s, %s, 'assistant:assistant:1', "
        "%s, %s, ARRAY['updateAgentDraft'])",
        (to_uuid(user.tenant_id, "ten"), run, user.actor.id, user.actor.id),
    )
    ctx = await m01.resolve_bearer(m01._seed("run", user.tenant_id, run))
    assert ctx.actor == user.actor and ctx.source == "assistant"
    return ctx, from_uuid(run, "run")


async def test_an_assistant_run_reads_its_own_entries_and_no_other_runs(
    harness: RealObservabilityHarness,
) -> None:
    """The meta assistant's run writes entries whose actor is its user (oaf-api#485). It reads
    them back by request id, because the entry records the run that wrote it; another run of the
    same user, and the user's own entry under the same request id, are not its own."""
    user = await harness.context("a", "session", "builder")
    mine, my_run = await _assistant_run(harness, user)
    theirs, _ = await _assistant_run(harness, user)
    written = _entry(mine, mine.request_id)
    await harness.audit.record_audit(mine, written)
    await harness.audit.record_audit(user, _entry(user, mine.request_id))
    stored = harness.m01.su.execute(
        "SELECT run_id, actor_kind, source FROM m13_observability.audit_entries "
        "WHERE target_id = %s",
        (written.target_id,),
    ).fetchone()
    assert stored is not None and tuple(stored) == (my_run, "user", "assistant")
    flt = AuditFilter(request_id=mine.request_id)
    own = (await harness.audit.query_audit(mine, flt, PageParams())).items
    assert [r.entry.target_id for r in own] == [written.target_id]
    assert (await harness.audit.query_audit(theirs, flt, PageParams())).items == []
    # A person's entry records no run, whoever writes it.
    row = harness.m01.su.execute(
        "SELECT count(*) FROM m13_observability.audit_entries "
        "WHERE request_id = %s AND run_id IS NULL",
        (mine.request_id,),
    ).fetchone()
    assert row == (1,)
