# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Test snapshots and the approval view over the real M6 (oaf-api#47, slice 2)."""

from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m06_agents import AgentVersionRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid

from oaf_api.m06_agents.service import PostgresAgents
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER, RealAgentsHarness


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def _draft(
    harness: RealAgentsHarness, ctx: TenantContext, prompt: str = "as tested", **fields: Any
) -> str:
    agent = await harness.service.create_agent(ctx, "A", None)
    await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt=prompt,
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
            **fields,
        ),
    )
    return agent.id


async def _edit(
    harness: RealAgentsHarness, ctx: TenantContext, agent_id: str, **fields: Any
) -> None:
    revision = (await harness.service.get_agent(ctx, agent_id)).revision
    await harness.service.update_agent_draft(ctx, agent_id, revision, AgentDraftChange(**fields))


# ------------------------------------------------------------------------------ test snapshots


async def test_a_snapshot_is_the_draft_at_one_revision_and_never_moves(
    harness: RealAgentsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    revision = (await harness.service.get_agent(ctx, agent)).revision
    snapshot = await harness.service.freeze_draft_for_test(ctx, agent)
    assert snapshot.startswith("snap_")
    await _edit(harness, ctx, agent, prompt="edited after the test started")
    for _ in range(2):  # every claim and resume reads the same definition
        frozen = await harness.service.get_test_snapshot(ctx, snapshot)
        assert frozen.configuration.prompt == "as tested"
    stored = harness.su.execute(
        "SELECT draft_revision FROM m06_agents.agent_test_snapshots WHERE id = %s",
        (to_uuid(snapshot, "snap"),),
    ).fetchone()
    assert stored == (revision,)


async def test_a_run_credential_reads_only_its_own_test_runs_snapshot(
    harness: RealAgentsHarness,
) -> None:
    """Under a ``run`` credential, ``get_test_snapshot`` admits exactly the snapshot the run's
    recorded scope names (``agent:<agt_…>:<snap_…>``). Another snapshot of the same agent, and a
    run whose scope names a published version, both answer ``agent.version_not_found``."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    mine = await harness.service.freeze_draft_for_test(ctx, agent)
    other = await harness.service.freeze_draft_for_test(ctx, agent)
    run = await harness.test_run_context("t1", agent, mine)
    frozen = await harness.service.get_test_snapshot(run, mine)
    assert frozen.configuration.prompt == "as tested"  # the control
    assert await _code(harness.service.get_test_snapshot(run, other)) == "agent.version_not_found"
    published_run = await harness.test_run_context("t1", agent, "1")
    assert await _code(harness.service.get_test_snapshot(published_run, mine)) == (
        "agent.version_not_found"
    )


@pytest.mark.parametrize("which", ["unknown", "malformed", "other_tenant"])
async def test_a_snapshot_that_is_not_there_answers_version_not_found(
    harness: RealAgentsHarness, which: str
) -> None:
    ctx = await harness.context("t1", "session", "owner")
    snapshot = {"unknown": new_id("snap"), "malformed": "snap_nope", "other_tenant": ""}[which]
    if which == "other_tenant":
        theirs = await harness.context("t2", "session", "owner")
        snapshot = await harness.service.freeze_draft_for_test(
            theirs, await _draft(harness, theirs)
        )
    assert await _code(harness.service.get_test_snapshot(ctx, snapshot)) == (
        "agent.version_not_found"
    )


async def test_a_snapshot_pins_child_agents_as_publish_would(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    child = await _draft(harness, ctx)
    agent = await _draft(harness, ctx, child_agents=[child])
    assert await _code(harness.service.freeze_draft_for_test(ctx, agent)) == (
        "agent.child_not_published"
    )
    revision = (await harness.service.get_agent(ctx, child)).revision
    await harness.service.publish_agent(ctx, child, revision)
    snapshot = await harness.service.freeze_draft_for_test(ctx, agent)
    frozen = await harness.service.get_test_snapshot(ctx, snapshot)
    assert frozen.child_agents == (AgentVersionRef(id=child, version=1),)


async def test_a_snapshot_retains_its_child_versions_until_it_is_released(
    harness: RealAgentsHarness,
) -> None:
    """Freezing a snapshot records retention references for the child versions it pinned, as a
    published version does. Deleting the child while the test can still run is refused,
    naming the snapshot, and the test run still resolves the child version it pinned. Once the
    snapshot is released (its run ended), the child goes."""
    ctx = await harness.context("t1", "session", "builder")
    child = await _draft(harness, ctx, prompt="child v1")
    revision = (await harness.service.get_agent(ctx, child)).revision
    await harness.service.publish_agent(ctx, child, revision)
    agent = await _draft(harness, ctx, child_agents=[child])
    snapshot = await harness.service.freeze_draft_for_test(ctx, agent)
    try:
        await harness.service.delete_agent(ctx, child)
    except ApiError as exc:
        refused: ApiError | None = exc
    else:
        refused = None
    assert refused is not None and refused.code == "agent.referenced"
    assert refused.details["referrers"] == [{"kind": "test_snapshot", "id": snapshot, "version": 1}]
    run = await harness.test_run_context("t1", agent, snapshot, children=[child])
    pinned = (await harness.service.get_test_snapshot(run, snapshot)).child_agents
    assert pinned == (AgentVersionRef(id=child, version=1),)
    resolved = await harness.service.get_frozen(run, pinned[0])
    assert resolved.configuration.prompt == "child v1"
    await harness.service.release_test_snapshot(ctx, snapshot)
    await harness.service.delete_agent(ctx, child)


async def test_a_draft_moved_while_freezing_is_frozen_at_its_new_revision(
    harness: RealAgentsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The draft is resolved holding no connection, then re-read under its row lock. A write that
    lands between the two moves the revision, so the round is taken again from the new draft:
    the snapshot carries the engine settings of the revision it records, never the settings
    resolved for an older one."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    real = PostgresAgents._resolve
    calls: list[int] = []

    async def moving(self: PostgresAgents, ctx_: TenantContext, row: Any) -> Any:
        resolved = await real(self, ctx_, row)
        if not calls:
            harness.su.execute(
                "UPDATE m06_agents.agents SET engine_settings = '{\"max_turns\": 3}'::jsonb, "
                "draft_revision = draft_revision + 1 WHERE id = %s",
                (to_uuid(agent, "agt"),),
            )
        calls.append(row.draft_revision)
        return resolved

    monkeypatch.setattr(PostgresAgents, "_resolve", moving)
    snapshot = await harness.service.freeze_draft_for_test(ctx, agent)
    frozen = await harness.service.get_test_snapshot(ctx, snapshot)
    assert len(calls) == 2
    assert frozen.engine_settings.model_dump() == {"max_turns": 3}
    stored = harness.su.execute(
        "SELECT draft_revision FROM m06_agents.agent_test_snapshots WHERE id = %s",
        (to_uuid(snapshot, "snap"),),
    ).fetchone()
    assert stored == (calls[1],)


# ------------------------------------------------------------------------------ approval view


async def test_the_approval_view_hashes_the_draft_and_its_revision(
    harness: RealAgentsHarness,
) -> None:
    """The same draft at the same revision hashes the same; any write moves it (R26). A draft
    never published is diffed against nothing, so every field it set is listed."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx, prompt="first")
    revision = (await harness.service.get_agent(ctx, agent)).revision
    view = await harness.service.approval_view(ctx, agent, revision)
    again = await harness.service.approval_view(ctx, agent, revision)
    assert view.content_hash == again.content_hash and view.content_hash.startswith("sha256:")
    assert 'prompt: null -> "first"' in view.diff.splitlines()
    await _edit(harness, ctx, agent)  # a save that changes no field still moves the revision
    moved = await harness.service.approval_view(ctx, agent, revision + 1)
    assert moved.content_hash != view.content_hash
    assert await _code(harness.service.approval_view(ctx, agent, revision)) == "agent.stale_draft"


async def test_the_approval_view_lists_a_child_agent_change(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    child = await _draft(harness, ctx)
    agent = await _draft(harness, ctx)
    for target in (child, agent):
        revision = (await harness.service.get_agent(ctx, target)).revision
        await harness.service.publish_agent(ctx, target, revision)
    await harness.service.stop_agent(ctx, agent)
    await harness.service.acquire_lock(ctx, agent)
    await _edit(harness, ctx, agent, child_agents=[child])
    revision = (await harness.service.get_agent(ctx, agent)).revision
    view = await harness.service.approval_view(ctx, agent, revision)
    assert view.diff.splitlines() == [
        f'child_agents: [] -> ["{child}"]',
        "allowed_hosts (unchanged): []",
    ]


async def test_the_approval_view_always_lists_the_allowed_hosts(
    harness: RealAgentsHarness,
) -> None:
    """oaf-box#60: a person approving a test run or a publish approves the hosts the agent can
    reach, so they are on the card whether or not they changed since the published version."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    await _edit(harness, ctx, agent, allowed_hosts=["feeds.example.org"])
    revision = (await harness.service.get_agent(ctx, agent)).revision
    view = await harness.service.approval_view(ctx, agent, revision)
    assert 'allowed_hosts: null -> ["feeds.example.org"]' in view.diff.splitlines()
    await harness.service.publish_agent(ctx, agent, revision)
    await harness.service.stop_agent(ctx, agent)
    await harness.service.acquire_lock(ctx, agent)
    await _edit(harness, ctx, agent, prompt="changed")
    revision = (await harness.service.get_agent(ctx, agent)).revision
    view = await harness.service.approval_view(ctx, agent, revision)
    assert view.diff.splitlines() == [
        'prompt: "as tested" -> "changed"',
        'allowed_hosts (unchanged): ["feeds.example.org"]',
    ]
    await _edit(harness, ctx, agent, allowed_hosts=["feeds.example.org", "api.example.com"])
    revision = (await harness.service.get_agent(ctx, agent)).revision
    lines = (await harness.service.approval_view(ctx, agent, revision)).diff.splitlines()
    assert (
        'allowed_hosts: ["feeds.example.org"] -> ["feeds.example.org","api.example.com"]' in lines
    )
    assert not any(line.startswith("allowed_hosts (unchanged)") for line in lines)
