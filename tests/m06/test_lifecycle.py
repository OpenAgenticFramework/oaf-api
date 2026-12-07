# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Stop, copy, delete, versions, events and the draft audit over the real M6 (oaf-api#47)."""

import asyncio
import json
import uuid
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m06_agents import AgentVersionRef, Referrer
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import PageParams

from oaf_api.m06_agents.service import PostgresAgents
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from tests.dbsupport import admin
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER, RealAgentsHarness


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def _draft(harness: RealAgentsHarness, prompt: str = "p") -> tuple[TenantContext, str]:
    ctx = await harness.context("t1", "session", "builder")
    agent = await harness.service.create_agent(ctx, "Helper", None)
    await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt=prompt,
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
        ),
    )
    return ctx, agent.id


async def _publish(harness: RealAgentsHarness, ctx: TenantContext, agent_id: str) -> int:
    revision = (await harness.service.get_agent(ctx, agent_id)).revision
    return (await harness.service.publish_agent(ctx, agent_id, revision)).version


def _events(harness: RealAgentsHarness, agent_id: str) -> list[tuple[str, dict[str, object]]]:
    rows = harness.su.execute(
        "SELECT type, payload FROM m06_agents.outbox WHERE payload ->> 'agent_id' = %s "
        "ORDER BY seq",
        (agent_id,),
    ).fetchall()
    return [(r[0], r[1]) for r in rows]


async def test_published_agent_takes_edits_to_its_next_version(harness: RealAgentsHarness) -> None:
    """OpenAgenticFramework#597: a person's edit of a published agent goes to its draft, and the
    live version and its state stay as they were."""
    ctx, agent_id = await _draft(harness)
    await _publish(harness, ctx, agent_id)
    revision = (await harness.service.get_agent(ctx, agent_id)).revision
    edited = await harness.service.update_agent_draft(
        ctx, agent_id, revision, AgentDraftChange(prompt="x")
    )
    assert (edited.state, edited.current_version, edited.prompt) == ("published", 1, "x")


async def test_stop_turns_off_own_entry_points_but_pinned_version_keeps_working(
    harness: RealAgentsHarness,
) -> None:
    ctx, agent_id = await _draft(harness, "v1")
    await _publish(harness, ctx, agent_id)
    referrer = Referrer(kind="workflow", id=new_id("wf"), version=1)
    v1 = AgentVersionRef(id=agent_id, version=1)
    await harness.service.add_references(ctx, referrer, [v1])
    await harness.service.stop_agent(ctx, agent_id)
    assert await _code(harness.service.current_published(ctx, agent_id)) == "agent.not_published"
    assert (await harness.service.get_frozen(ctx, v1)).configuration.prompt == "v1"
    with pytest.raises(ApiError) as refused:
        await harness.service.delete_agent(ctx, agent_id)
    assert refused.value.code == "agent.referenced"
    assert refused.value.details == {
        "referrers": [{"kind": "workflow", "id": referrer.id, "version": 1}]
    }
    assert [t for t, _ in _events(harness, agent_id)] == [
        "agents.agent.created",
        "agents.version.published",
        "agents.agent.stopped",
    ]


async def test_stop_with_cancel_running_fails_closed_until_m9_is_wired(
    harness: RealAgentsHarness,
) -> None:
    ctx, agent_id = await _draft(harness)
    await _publish(harness, ctx, agent_id)
    stopping = harness.service.stop_agent(ctx, agent_id, cancel_running=True)
    assert await _code(stopping) == "platform.unavailable"
    # Nothing changed: still published, no stop event.
    assert (await harness.service.current_published(ctx, agent_id)).version == 1
    assert "agents.agent.stopped" not in [t for t, _ in _events(harness, agent_id)]


async def test_delete_keeps_the_row_and_retires_every_version_number(
    harness: RealAgentsHarness,
) -> None:
    ctx, agent_id = await _draft(harness, "kept")
    await _publish(harness, ctx, agent_id)
    await harness.service.delete_agent(ctx, agent_id)
    row = harness.su.execute(
        "SELECT state, deleted_at IS NOT NULL FROM m06_agents.agents WHERE id = %s",
        (to_uuid(agent_id, "agt"),),
    ).fetchone()
    assert row == ("deleted", True)
    assert harness.version_count(to_uuid(agent_id, "agt")) == 1
    assert await _code(harness.service.get_agent(ctx, agent_id)) == "agent.not_found"
    assert await _code(harness.service.delete_agent(ctx, agent_id)) == "agent.not_found"
    listed = await harness.service.list_agents(ctx, None, None, PageParams(limit=50))
    assert agent_id not in [a.id for a in listed.items]
    assert ("agents.agent.deleted", {"agent_id": agent_id}) in _events(harness, agent_id)
    # A reference to a deleted agent's version cannot be recorded.
    referrer = Referrer(kind="workflow", id=new_id("wf"), version=1)
    adding = harness.service.add_references(
        ctx, referrer, [AgentVersionRef(id=agent_id, version=1)]
    )
    assert await _code(adding) == "agent.version_not_found"


async def test_copy_is_a_new_draft_of_the_callers_and_owns_its_lock(
    harness: RealAgentsHarness,
) -> None:
    ctx, agent_id = await _draft(harness, "original")
    await _publish(harness, ctx, agent_id)
    other = await harness.context("t1", "session", "admin")
    copy = await harness.service.copy_agent(other, agent_id, None)
    assert (copy.name, copy.prompt, copy.state, copy.created_by) == (
        "Helper (copy)",
        "original",
        "draft",
        other.actor.id,
    )
    assert copy.lock is not None and copy.lock.holder == other.actor.id
    assert (await harness.service.current_published(ctx, agent_id)).version == 1


async def test_versions_are_listed_newest_first_and_read_back_frozen(
    harness: RealAgentsHarness,
) -> None:
    ctx, agent_id = await _draft(harness, "one")
    await _publish(harness, ctx, agent_id)
    await harness.service.stop_agent(ctx, agent_id)
    await harness.service.acquire_lock(ctx, agent_id)
    revision = (await harness.service.get_agent(ctx, agent_id)).revision
    await harness.service.update_agent_draft(ctx, agent_id, revision, AgentDraftChange(prompt="2"))
    await _publish(harness, ctx, agent_id)
    page = await harness.service.list_versions(ctx, agent_id, PageParams(limit=1))
    assert [v.version for v in page.items] == [2] and page.next_cursor is not None
    rest = await harness.service.list_versions(
        ctx, agent_id, PageParams(limit=1, cursor=page.next_cursor)
    )
    assert [v.version for v in rest.items] == [1]
    one = await harness.service.get_version(ctx, agent_id, 1)
    assert one.definition.configuration.prompt == "one"
    assert await _code(harness.service.get_version(ctx, agent_id, 3)) == ("agent.version_not_found")


async def test_a_draft_update_audits_each_changed_field_with_its_old_and_new_value(
    harness: RealAgentsHarness,
) -> None:
    ctx, agent_id = await _draft(harness, "before")
    revision = (await harness.service.get_agent(ctx, agent_id)).revision
    await harness.service.update_agent_draft(
        ctx, agent_id, revision, AgentDraftChange(prompt="after")
    )
    row = harness.su.execute(
        "SELECT before, after FROM m13_observability.audit_entries "
        "WHERE target_id = %s AND action = 'agents.agent.updated' ORDER BY at DESC LIMIT 1",
        (agent_id,),
    ).fetchone()
    assert row is not None
    before, after = (json.loads(v) if isinstance(v, str) else v for v in row)
    assert before == {"revision": revision, "prompt": "before"}
    assert after == {"revision": revision + 1, "prompt": "after"}


async def test_publish_holds_the_pinned_providers_in_its_write(harness: RealAgentsHarness) -> None:
    ctx, agent_id = await _draft(harness)
    await _publish(harness, ctx, agent_id)
    assert harness.pins.held == [[STUB_PROVIDER]]


async def test_references_never_cross_the_wall(harness: RealAgentsHarness) -> None:
    """Section 2's references between two tenants (oaf-api#47).

    Tenant 2 pinning tenant 1's real published version is answered exactly as a pin of an agent
    that does not exist, and records nothing; tenant 2 releasing a referrer with the same key as
    tenant 1's removes none of tenant 1's pins; and tenant 1's newer version is offered to tenant 1
    (the positive control) and never to tenant 2.
    """
    ctx, agent_id = await _draft(harness, "v1")
    await _publish(harness, ctx, agent_id)
    referrer = Referrer(kind="workflow", id=new_id("wf"), version=1)
    v1 = AgentVersionRef(id=agent_id, version=1)
    await harness.service.add_references(ctx, referrer, [v1])
    # A second version, so there is something newer to offer.
    await harness.service.stop_agent(ctx, agent_id)
    revision = (await harness.service.get_agent(ctx, agent_id)).revision
    await harness.service.update_agent_draft(ctx, agent_id, revision, AgentDraftChange(prompt="v2"))
    assert await _publish(harness, ctx, agent_id) == 2

    other = await harness.context("t2", "session", "owner")
    pins = [
        await _code(
            harness.service.add_references(
                other,
                Referrer(kind="workflow", id=new_id("wf"), version=1),
                [AgentVersionRef(id=target, version=1)],
            )
        )
        for target in (agent_id, new_id("agt"))
    ]
    assert pins == ["agent.version_not_found", "agent.version_not_found"]

    await harness.service.release_references(other, referrer)
    # Read as the cluster administrator, across both tenants: tenant 1's one pin is still there,
    # and tenant 2's refused pin of it wrote no row in either tenant.
    rows = harness.su.execute(
        "SELECT referrer_id FROM m06_agents.version_references WHERE agent_id = %s",
        (to_uuid(agent_id, "agt"),),
    ).fetchall()
    assert [r[0] for r in rows] == [referrer.id]
    assert await _code(harness.service.delete_agent(ctx, agent_id)) == "agent.referenced"

    offered = await harness.service.newer_versions(ctx, [v1])
    assert [(o.current.version, o.newer.version) for o in offered] == [(1, 2)]
    assert await harness.service.newer_versions(other, [v1]) == []


# M11's side of the agent lifecycle lock, written out as oaf-triggers takes it rather than read
# from the code under test: a key that drifts from it fails here.
_M11_AGENT_LOCK = (
    "SELECT pg_advisory_xact_lock(hashtextextended('oaf.agent_lifecycle:' || %s || ':' || %s, 0))"
)


async def _waits_for_m11(
    harness: RealAgentsHarness, ctx: TenantContext, agent_id: str, change: object
) -> None:
    """``change`` (a coroutine) does not commit while M11 holds the agent's lifecycle lock, and
    completes once M11's transaction ends."""
    tenant = str(to_uuid(ctx.tenant_id, "ten"))
    with admin(harness.database) as m11, m11.transaction():
        m11.execute(_M11_AGENT_LOCK, (tenant, agent_id))
        task = asyncio.ensure_future(change)  # type: ignore[arg-type]
        await asyncio.sleep(1.0)
        assert not task.done(), "the change committed while M11 held the agent's lock"
    await asyncio.wait_for(task, timeout=10)


async def test_publish_stop_and_delete_wait_for_m11s_hold_on_the_agent(
    harness: RealAgentsHarness,
) -> None:
    """M11 reads ``current_published`` under this lock before it writes a trigger, so a publish,
    stop or delete must not commit while M11 holds it (oaf-triggers#4)."""
    ctx, agent_id = await _draft(harness)
    revision = (await harness.service.get_agent(ctx, agent_id)).revision
    await _waits_for_m11(
        harness, ctx, agent_id, harness.service.publish_agent(ctx, agent_id, revision)
    )
    assert (await harness.service.current_published(ctx, agent_id)).version == 1

    await _waits_for_m11(harness, ctx, agent_id, harness.service.stop_agent(ctx, agent_id))
    assert await _code(harness.service.current_published(ctx, agent_id)) == "agent.not_published"

    await _waits_for_m11(harness, ctx, agent_id, harness.service.delete_agent(ctx, agent_id))
    assert await _code(harness.service.get_agent(ctx, agent_id)) == "agent.not_found"

    # A hold keyed on another tenant is not this agent's lock: the key carries the tenant.
    other, other_agent = await _draft(harness)
    await _publish(harness, other, other_agent)
    with admin(harness.database) as m11, m11.transaction():
        m11.execute(_M11_AGENT_LOCK, (str(uuid.uuid4()), other_agent))
        await asyncio.wait_for(harness.service.stop_agent(other, other_agent), timeout=10)


class _M11:
    """M11's ``set_triggers_enabled_for``, recording each call and, at the moment of the call,
    the agent's committed state and whether anyone holds its lifecycle lock."""

    def __init__(self, harness: RealAgentsHarness, fail: bool = False) -> None:
        self.harness = harness
        self.fail = fail
        self.calls: list[tuple[str, int, bool, str, bool]] = []

    async def set_triggers_enabled_for(self, ctx: TenantContext, target: Any, enabled: bool) -> int:
        tenant = str(to_uuid(ctx.tenant_id, "ten"))
        state = self.harness.su.execute(
            "SELECT state FROM m06_agents.agents WHERE id = %s", (to_uuid(target.id, "agt"),)
        ).fetchone()
        free = self.harness.su.execute(
            "SELECT pg_try_advisory_xact_lock(hashtextextended("
            "'oaf.agent_lifecycle:' || %s || ':' || %s, 0))",
            (tenant, target.id),
        ).fetchone()
        assert state is not None and free is not None
        self.calls.append((target.id, target.version, enabled, state[0], free[0]))
        if self.fail:
            raise ApiError("platform.unavailable", status=503)
        return 0


def _with_m11(harness: RealAgentsHarness, m11: _M11) -> PostgresAgents:
    return PostgresAgents(
        harness.engine,
        harness.audit,
        harness.m01.authorizer,
        harness.models,
        harness.engines,
        tools=harness.tools,
        connections=harness.connections,
        pins=harness.pins,
        scopes=harness.m01.credentials,
        clock=harness.now,
        triggers=m11,
    )


async def test_publish_stop_and_delete_tell_m11_after_their_commit(
    harness: RealAgentsHarness,
) -> None:
    """oaf-triggers#30: each change reaches M11 once it has committed (M11 reads the committed
    state) and outside the lifecycle lock (M11 takes it too, so a call from inside would wait on
    itself)."""
    m11 = _M11(harness)
    harness.service = _with_m11(harness, m11)
    ctx, agent_id = await _draft(harness)
    await _publish(harness, ctx, agent_id)
    await harness.service.stop_agent(ctx, agent_id)
    await _publish(harness, ctx, agent_id)
    await harness.service.delete_agent(ctx, agent_id)
    assert m11.calls == [
        (agent_id, 1, True, "published", True),
        (agent_id, 1, False, "draft", True),
        (agent_id, 2, True, "published", True),
        (agent_id, 2, False, "deleted", True),
    ]
    # A draft that was never published has no triggers to stop.
    owner, never = await _draft(harness)
    await harness.service.delete_agent(owner, never)
    assert len(m11.calls) == 4


async def test_a_change_m11_could_not_follow_still_answers_as_committed(
    harness: RealAgentsHarness,
) -> None:
    """The change has committed, so M11 being unreachable is logged and the caller gets the
    change's own answer, never an error for a publish that happened."""
    m11 = _M11(harness, fail=True)
    harness.service = _with_m11(harness, m11)
    ctx, agent_id = await _draft(harness)
    assert await _publish(harness, ctx, agent_id) == 1
    assert (await harness.service.current_published(ctx, agent_id)).version == 1
    assert (await harness.service.stop_agent(ctx, agent_id)).id == agent_id
    assert [c[2] for c in m11.calls] == [True, False]
