# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Exporting from one workspace and importing into another, against the real M6 and M8
(oaf-api#98).

The definitions are the **newsletter starter's**, created through the ordinary calls, so what
travels is a workflow a release ships rather than one written to suit the test: one workflow, two
agents (the starter's reader and a child agent of it), a connection the email step uses, and a
model. Both workspaces are on one database behind the tenant wall, which is what makes "imported
into another workspace" a real statement here.

``tests/transfer`` pins the file's shape and every refusal without an install; this pins what the
two workspaces actually end up holding, and that a half-done import leaves nothing behind.
"""

import json
from collections.abc import AsyncIterator, Sequence
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m04_providers import ModelDefaults, ModelRef
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1

from oaf_api.m05_tools.catalogue import BUILTIN_TOOLS, StaticToolCatalogue
from oaf_api.m06_agents.types import AgentDraftChange
from oaf_api.starters.service import Starters
from oaf_api.transfer.service import Transfers
from oaf_api.transfer.types import DefinitionBundle, ImportedModelChoice
from tests.dbsupport import Install
from tests.m06.harness import STUB_PROVIDER, STUB_TOOLS_MODEL, StubConnections
from tests.m08.harness import RealWorkflowsHarness
from tests.starters.shipped import shipped_tools
from tests.starters.test_newsletter import VALUES


class StubProviderKinds:
    """M4's ``provider_kinds``: the kind of each provider this test planted, and nothing for one
    it did not -- which is what M4 answers for a provider that is gone."""

    def __init__(self, kinds: dict[str, str]) -> None:
        self.kinds = kinds
        self.asked: list[list[str]] = []

    async def provider_kinds(
        self, ctx: TenantContext, provider_ids: Sequence[str]
    ) -> dict[str, str]:
        self.asked.append(list(provider_ids))
        return {one: self.kinds[one] for one in provider_ids if one in self.kinds}


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    h.models.defaults = ModelDefaults(
        new_agent_model=ModelRef(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL)
    )
    # The feed and email tools are the shipped package's, which a real install registers at start.
    h.agents._platform_names = frozenset({"internal.example.net"})
    h.agents._tools = StaticToolCatalogue((*BUILTIN_TOOLS, *shipped_tools()))
    try:
        yield h
    finally:
        await h.close()


def catalogue() -> StaticToolCatalogue:
    """M5's catalogue as a real install registers it: the built-ins and the shipped package."""
    return StaticToolCatalogue((*BUILTIN_TOOLS, *shipped_tools()))


def transfers(h: RealWorkflowsHarness, providers: StubProviderKinds | None = None) -> Transfers:
    return Transfers(
        h.agents,
        h.service,
        h.connections,
        providers or StubProviderKinds({STUB_PROVIDER: "openai"}),
        catalogue(),
        h.m01.authorizer,
        CATALOGUE_V1,
    )


def starters(h: RealWorkflowsHarness) -> Starters:
    return Starters(h.agents, h.service, h.connections, h.models)


def values(h: RealWorkflowsHarness, ctx: TenantContext, kind: str = "gmail") -> dict[str, Any]:
    return {**VALUES, "connection_id": h.connections.add(ctx.actor.id, kind=kind)}


async def built_in_t1(h: RealWorkflowsHarness, ctx: TenantContext) -> tuple[str, str, str]:
    """The starter's workflow and reader in ``ctx``'s workspace, with the reader given the
    workflow's connection and a child agent: ``(workflow id, reader id, child id)``."""
    chosen = values(h, ctx)
    used = await starters(h).use_starter(ctx, "newsletter", chosen, "en")
    assert used.workflow_id is not None
    child = await h.agents.create_agent(ctx, "Aide", None)
    reader = await h.agents.get_agent(ctx, used.agent_ids[0])
    await h.agents.update_agent_draft(
        ctx,
        reader.id,
        reader.revision,
        AgentDraftChange(child_agents=[child.id], connections=[chosen["connection_id"]]),
    )
    return used.workflow_id, used.agent_ids[0], child.id


def answers(bundle: DefinitionBundle, connection_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Every blank of ``bundle`` filled with the target workspace's own connection and provider."""
    connections = {blank.name: connection_id for blank in bundle.connections}
    models = {
        blank.name: ImportedModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL)
        for blank in bundle.models
    }
    return connections, models


async def holdings(h: RealWorkflowsHarness, ctx: TenantContext) -> tuple[int, int]:
    agents = await h.agents.list_agents(ctx, None, None, PageParams())
    workflows = await h.service.list_workflows(ctx, None, None, PageParams())
    return len(agents.items), len(workflows.items)


# ------------------------------------------------------------------ the whole journey


async def test_a_workflow_and_its_two_agents_cross_into_another_workspace(
    harness: RealWorkflowsHarness,
) -> None:
    """The ticket's first done-when: exported from one workspace, imported into another, and both
    drafts validate there once the blanks are filled."""
    ana = await harness.context("t1", "session", "builder")
    workflow_id, reader_id, child_id = await built_in_t1(harness, ana)
    bundle = await transfers(harness).export_definitions(ana, [], [workflow_id])
    reader_name = f"{VALUES['name']}: feed reader"
    assert [a.name for a in bundle.agents] == [reader_name, "Aide"]
    assert [w.name for w in bundle.workflows] == [VALUES["name"]]
    assert [(b.name, b.kind) for b in bundle.connections] == [("gmail", "gmail")]

    bob = await harness.context("t2", "session", "builder")
    mine = harness.connections.add(bob.actor.id, kind="gmail")
    preview = await transfers(harness).preview_import(bob, bundle)
    assert preview.missing == []
    assert set(preview.agents) == {a.name for a in bundle.agents}
    assert [b.name for b in preview.connections] == ["gmail"]
    assert [one.item for one in preview.may_hold_secrets] == [f"workflow:{VALUES['name']}"]

    connections, models = answers(bundle, mine)
    made = await transfers(harness).import_definitions(bob, bundle, connections, models)
    assert len(made.agents) == 2 and len(made.workflows) == 1
    by_name = {one.name: one.agent_id for one in made.agents}
    imported = await harness.service.get_workflow(bob, made.workflows[0].workflow_id)
    assert imported.state == "draft" and imported.published_version is None
    # The graph validates in the new workspace: no problems, and every reference resolved.
    assert imported.problems == []
    settings = {node.id: node.settings for node in imported.graph.nodes}
    assert settings["read"]["agent_id"] == by_name[reader_name]
    assert settings["send"]["connection_id"] == mine
    assert settings["write"]["quick_agent"]["model"]["provider_id"] == STUB_PROVIDER
    # And both agents publish, which is M6's own check that a draft is whole.
    aide = await harness.agents.get_agent(bob, by_name["Aide"])
    await harness.agents.publish_agent(bob, aide.id, aide.revision)
    reader = await harness.agents.get_agent(bob, by_name[reader_name])
    assert reader.child_agents == [aide.id]
    assert reader.connections == [mine]
    # M6 asks its own stand-in for M5, so the connection chosen at import is planted there too.
    checks = StubConnections()
    checks.infos[mine] = checks.infos[checks.add(kind="gmail")]
    checks.usable.add(mine)
    harness.agents._connections = checks
    await harness.agents.publish_agent(bob, reader.id, reader.revision)
    # Nothing of the source moved or was published.
    assert (await harness.agents.get_agent(ana, reader_id)).state == "draft"
    assert (await harness.agents.get_agent(ana, child_id)).state == "draft"
    assert await holdings(harness, ana) == (2, 1)


async def test_the_file_carries_no_identifier_of_the_workspace_it_came_from(
    harness: RealWorkflowsHarness,
) -> None:
    """The ticket's second done-when, end to end: the real ids of the real rows, and none of them
    in the file."""
    ana = await harness.context("t1", "session", "builder")
    workflow_id, reader_id, child_id = await built_in_t1(harness, ana)
    bundle = await transfers(harness).export_definitions(ana, [], [workflow_id])
    written = json.dumps(bundle.model_dump(mode="json"))
    planted = [
        workflow_id,
        reader_id,
        child_id,
        ana.actor.id,
        ana.tenant_id,
        STUB_PROVIDER,
        *harness.connections.rows,
    ]
    assert [one for one in planted if one in written] == []


async def test_what_the_chosen_definitions_depend_on_comes_too(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    workflow_id, reader_id, child_id = await built_in_t1(harness, ana)
    # Asked for the workflow alone: the agent it uses and that agent's child arrive with it.
    bundle = await transfers(harness).export_definitions(ana, [], [workflow_id])
    assert len(bundle.agents) == 2
    # Asked for the child alone: nothing else, because it depends on nothing.
    only = await transfers(harness).export_definitions(ana, [child_id], [])
    assert [a.name for a in only.agents] == ["Aide"] and only.workflows == []
    # Asked for the reader: its child, and not the workflow that uses it.
    up = await transfers(harness).export_definitions(ana, [reader_id], [])
    assert len(up.agents) == 2 and up.workflows == []


# ------------------------------------------------------------------ the refusals


async def test_an_import_that_fails_half_way_leaves_nothing_behind(
    harness: RealWorkflowsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The ticket's fourth done-when. The agents are created before the workflow, so a workflow
    that cannot be created is exactly the half-done case."""
    ana = await harness.context("t1", "session", "builder")
    workflow_id, _, _ = await built_in_t1(harness, ana)
    bundle = await transfers(harness).export_definitions(ana, [], [workflow_id])
    bob = await harness.context("t2", "session", "builder")
    mine = harness.connections.add(bob.actor.id, kind="gmail")
    connections, models = answers(bundle, mine)

    async def fail(*_: object, **__: object) -> None:
        raise ApiError("platform.unavailable", status=503)

    monkeypatch.setattr(harness.service, "create_workflow", fail)
    with pytest.raises(ApiError, match="platform.unavailable"):
        await transfers(harness).import_definitions(bob, bundle, connections, models)
    assert await holdings(harness, bob) == (0, 0)


async def test_a_draft_write_that_fails_also_leaves_nothing_behind(
    harness: RealWorkflowsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other half: the creates all succeeded and a fill-in failed, so the undo has to remove
    a workflow as well as the agents."""
    ana = await harness.context("t1", "session", "builder")
    workflow_id, _, _ = await built_in_t1(harness, ana)
    bundle = await transfers(harness).export_definitions(ana, [], [workflow_id])
    bob = await harness.context("t2", "session", "builder")
    mine = harness.connections.add(bob.actor.id, kind="gmail")
    connections, models = answers(bundle, mine)

    async def fail(*_: object, **__: object) -> None:
        raise ApiError("platform.unavailable", status=503)

    monkeypatch.setattr(harness.service, "update_workflow_draft", fail)
    with pytest.raises(ApiError, match="platform.unavailable"):
        await transfers(harness).import_definitions(bob, bundle, connections, models)
    assert await holdings(harness, bob) == (0, 0)


async def test_a_person_who_cannot_create_is_refused_before_anything_is_made(
    harness: RealWorkflowsHarness,
) -> None:
    """The ticket's fifth done-when."""
    ana = await harness.context("t1", "session", "builder")
    workflow_id, _, _ = await built_in_t1(harness, ana)
    bundle = await transfers(harness).export_definitions(ana, [], [workflow_id])
    viewer = await harness.context("t2", "session", "viewer")
    with pytest.raises(ApiError, match="auth.forbidden"):
        await transfers(harness).preview_import(viewer, bundle)
    with pytest.raises(ApiError, match="auth.forbidden"):
        await transfers(harness).import_definitions(viewer, bundle, {}, {})
    assert await holdings(harness, await harness.context("t2", "session", "builder")) == (0, 0)


async def test_a_missing_tool_is_reported_and_then_refused(
    harness: RealWorkflowsHarness,
) -> None:
    """The ticket's third done-when, for the tool. The preview lists every one; the import
    refuses with M05's own code."""
    ana = await harness.context("t1", "session", "builder")
    workflow_id, _, _ = await built_in_t1(harness, ana)
    bundle = await transfers(harness).export_definitions(ana, [], [workflow_id])
    document = bundle.model_dump(mode="json")
    document["agents"][0]["tools"] = [
        {"tool_id": "nothing.here", "schema_version": 1, "approval_off": False}
    ]
    edited = DefinitionBundle.model_validate(document)
    bob = await harness.context("t2", "session", "builder")
    mine = harness.connections.add(bob.actor.id, kind="gmail")
    preview = await transfers(harness).preview_import(bob, edited)
    assert [(one.kind, one.ref) for one in preview.missing] == [("tool", "nothing.here@1")]
    connections, models = answers(edited, mine)
    with pytest.raises(ApiError) as caught:
        await transfers(harness).import_definitions(bob, edited, connections, models)
    assert caught.value.code == "tool.version_not_found"
    assert caught.value.details["missing"][0]["ref"] == "nothing.here@1"
    assert await holdings(harness, bob) == (0, 0)


async def test_a_connection_of_the_wrong_kind_and_one_that_is_not_the_callers_are_refused(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    workflow_id, _, _ = await built_in_t1(harness, ana)
    bundle = await transfers(harness).export_definitions(ana, [], [workflow_id])
    bob = await harness.context("t2", "session", "builder")
    wrong = harness.connections.add(bob.actor.id, kind="github_token")
    connections, models = answers(bundle, wrong)
    with pytest.raises(ApiError) as kind:
        await transfers(harness).import_definitions(bob, bundle, connections, models)
    assert kind.value.details == {
        "field": "connections",
        "reason": "connection_kind",
        "name": "gmail",
        "expected": "gmail",
    }
    # And one that belongs to somebody else is M5's refusal, not this module's.
    theirs = harness.connections.add(ana.actor.id, kind="gmail")
    connections, models = answers(bundle, theirs)
    with pytest.raises(ApiError, match="connection.use_forbidden"):
        await transfers(harness).import_definitions(bob, bundle, connections, models)
    assert await holdings(harness, bob) == (0, 0)


async def test_a_provider_this_workspace_does_not_have_is_refused(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    workflow_id, _, _ = await built_in_t1(harness, ana)
    bundle = await transfers(harness).export_definitions(ana, [], [workflow_id])
    bob = await harness.context("t2", "session", "builder")
    mine = harness.connections.add(bob.actor.id, kind="gmail")
    connections, models = answers(bundle, mine)
    nothing = StubProviderKinds({})
    with pytest.raises(ApiError, match="provider.not_found"):
        await transfers(harness, nothing).import_definitions(bob, bundle, connections, models)
    assert await holdings(harness, bob) == (0, 0)


async def test_another_workspaces_definition_cannot_be_exported(
    harness: RealWorkflowsHarness,
) -> None:
    """The export uses the caller's own permissions: another workspace's workflow or agent is
    answered exactly as one that does not exist."""
    ana = await harness.context("t1", "session", "builder")
    workflow_id, reader_id, _ = await built_in_t1(harness, ana)
    bob = await harness.context("t2", "session", "builder")
    with pytest.raises(ApiError, match="workflow.not_found"):
        await transfers(harness).export_definitions(bob, [], [workflow_id])
    for agent_id in (reader_id, "agt_" + "0" * 32):
        with pytest.raises(ApiError, match="auth.forbidden"):
            await transfers(harness).export_definitions(bob, [agent_id], [])


async def test_a_run_credential_is_not_admitted(harness: RealWorkflowsHarness) -> None:
    """A definition file is a person moving their own work; nothing of a run's reaches for one."""
    ana = await harness.context("t1", "session", "builder")
    workflow_id, _, _ = await built_in_t1(harness, ana)
    bundle = await transfers(harness).export_definitions(ana, [], [workflow_id])
    run = await harness.context("t1", "run")
    for call in (
        transfers(harness).export_definitions(run, [], [workflow_id]),
        transfers(harness).preview_import(run, bundle),
        transfers(harness).import_definitions(run, bundle, {}, {}),
    ):
        with pytest.raises(ApiError, match="auth.credential_kind_not_accepted"):
            await call


async def test_nothing_to_export_is_refused(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    with pytest.raises(ApiError) as caught:
        await transfers(harness).export_definitions(ana, [], [])
    assert caught.value.details == {"field": "agent_ids", "reason": "required"}
