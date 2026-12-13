# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the transfer service asks, in what order, and what it undoes (oaf-api#98).

Over the in-memory M6, M8, M5, M4 and M1 of ``fakes``, which make those modules' own refusals with
their own codes. ``tests/m08/test_transfer.py`` is the same journey over the real ones on a real
database; this is the half that can drive one call into failing and look at what is left.
"""

from typing import Any

import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1, NodeKindCatalogue

from oaf_api.m06_agents.service import EDIT as AGENT_EDIT
from oaf_api.m08_workflows.service import EDIT as WORKFLOW_EDIT
from oaf_api.transfer.service import Transfers
from oaf_api.transfer.types import MAX_ITEMS, DefinitionBundle, ImportedModelChoice
from tests.transfer.definitions import (
    CHILD_WORKFLOW,
    GIT_CONNECTION,
    HELPER,
    NEWSLETTER_ID,
    PROVIDER,
    READER,
    SEND_CONNECTION,
    agent,
    child_workflow,
    workflow,
)
from tests.transfer.fakes import (
    FakeAgents,
    FakeAuthorizer,
    FakeConnections,
    FakeProviders,
    FakeTools,
    FakeWorkflows,
    context,
)

MY_GMAIL = "conn_" + "e" * 32
MY_GITHUB = "conn_" + "f" * 32
MY_PROVIDER = "prv_" + "0" * 32

BOTH = {AGENT_EDIT, WORKFLOW_EDIT}
#: What every workflow of the sample uses to remember between runs.
MEMORY = {("memory.read", 1), ("memory.save", 1)}
SHIPPED = {("rss.read", 1), ("gmail.send", 1), *MEMORY}
KINDS = {SEND_CONNECTION: "gmail", GIT_CONNECTION: "github_token"}
MINE = {MY_GMAIL: "gmail", MY_GITHUB: "github_token"}


class World:
    """One install: the five modules and the service over them."""

    def __init__(
        self,
        *,
        actions: set[str] | None = None,
        connections: dict[str, str] | None = None,
        providers: dict[str, str] | None = None,
        tools: set[tuple[str, int]] | None = None,
        catalogue: NodeKindCatalogue = CATALOGUE_V1,
        agents: Any = None,
        workflows: Any = None,
    ) -> None:
        self.agents = agents if agents is not None else FakeAgents()
        self.workflows = workflows if workflows is not None else FakeWorkflows()
        self.connections = FakeConnections(KINDS if connections is None else connections)
        self.providers = FakeProviders({PROVIDER: "openai"} if providers is None else providers)
        self.tools = FakeTools(SHIPPED if tools is None else tools)
        self.m01 = FakeAuthorizer(BOTH if actions is None else actions)
        self.transfers = Transfers(
            self.agents,
            self.workflows,
            self.connections,
            self.providers,
            self.tools,
            self.m01,
            catalogue,
        )


def source() -> World:
    """The workspace the file is made in: the reader, a helper it uses, and two workflows."""
    reader = agent(child_agents=[HELPER])
    helper = agent(agent_id=HELPER, name="aide", child_agents=[])
    return World(
        agents=FakeAgents([reader, helper]),
        workflows=FakeWorkflows([workflow(), child_workflow()]),
    )


def target(**more: Any) -> World:
    more.setdefault("connections", MINE)
    more.setdefault("providers", {MY_PROVIDER: "openai"})
    return World(**more)


def answers(bundle: DefinitionBundle) -> tuple[dict[str, str], dict[str, ImportedModelChoice]]:
    pick = {"gmail": MY_GMAIL, "github_token": MY_GITHUB}
    connections = {b.name: pick[b.kind or "gmail"] for b in bundle.connections}
    models = {
        b.name: ImportedModelChoice(provider_id=MY_PROVIDER, model_name=b.model_name)
        for b in bundle.models
    }
    return connections, models


async def exported(world: World | None = None) -> DefinitionBundle:
    here = world or source()
    return await here.transfers.export_definitions(context(), [], [NEWSLETTER_ID])


# ------------------------------------------------------------------ the dependency walk


async def test_the_chosen_workflow_brings_what_it_depends_on() -> None:
    bundle = await exported()
    assert [a.name for a in bundle.agents] == ["feed reader", "aide"]
    assert [w.name for w in bundle.workflows] == ["daily news", "tell me it broke"]


async def test_a_dependency_the_caller_cannot_read_is_left_out_and_said_so() -> None:
    """An export that failed on one unreadable child would be an export nobody can make; a silent
    drop would be a draft the person cannot publish and was not told about."""
    here = source()
    here.agents.hidden.add(HELPER)
    bundle = await here.transfers.export_definitions(context(), [], [NEWSLETTER_ID])
    assert [a.name for a in bundle.agents] == ["feed reader"]
    assert bundle.agents[0].child_agents == []
    assert "references_that_could_not_be_read" in bundle.agents[0].left_out


async def test_an_id_the_caller_asked_for_and_cannot_read_is_refused() -> None:
    here = source()
    here.workflows.hidden.add(NEWSLETTER_ID)
    with pytest.raises(ApiError, match="workflow.not_found"):
        await here.transfers.export_definitions(context(), [], [NEWSLETTER_ID])
    here.agents.hidden.add(HELPER)
    with pytest.raises(ApiError, match="agent.not_found"):
        await here.transfers.export_definitions(context(), [HELPER], [])


async def test_a_file_that_would_hold_too_much_is_refused() -> None:
    many = [agent(agent_id=f"agt_{n:032x}", name=f"agent {n}") for n in range(MAX_ITEMS + 2)]
    here = World(agents=FakeAgents(many))
    with pytest.raises(ApiError) as caught:
        await here.transfers.export_definitions(context(), [one.id for one in many], [])
    assert caught.value.details == {
        "field": "bundle",
        "reason": "too_many_items",
        "limit": MAX_ITEMS,
    }


async def test_a_connection_the_exporter_may_not_use_still_becomes_a_blank() -> None:
    here = source()
    here.connections.usable = {GIT_CONNECTION}
    bundle = await here.transfers.export_definitions(context(), [], [NEWSLETTER_ID])
    assert [(b.name, b.kind) for b in bundle.connections] == [
        ("connection", None),
        ("github_token", "github_token"),
    ]


async def test_only_the_providers_and_connections_the_file_lists_are_asked_about() -> None:
    here = source()
    await here.transfers.export_definitions(context(), [], [NEWSLETTER_ID])
    # One at a time, because M5 refuses a whole list when one entry is refused.
    assert here.connections.asked == [[SEND_CONNECTION], [GIT_CONNECTION]]
    # And one call for the providers, naming each of the file's models' providers once.
    assert here.providers.asked == [[PROVIDER, PROVIDER]]


# ------------------------------------------------------------------ the preview


async def test_the_preview_says_what_would_be_made_and_writes_nothing() -> None:
    bundle = await exported()
    here = target()
    preview = await here.transfers.preview_import(context(), bundle)
    assert preview.agents == ["feed reader", "aide"]
    assert preview.workflows == ["daily news", "tell me it broke"]
    assert [b.name for b in preview.connections] == ["gmail", "github_token"]
    assert [b.name for b in preview.models] == ["openai/a-model", "openai/a-smaller-model"]
    assert preview.missing == []
    assert [one.item for one in preview.may_hold_secrets] == ["workflow:daily news"]
    assert (here.agents.created, here.workflows.created) == ([], [])


async def test_the_preview_lists_every_tool_and_step_kind_this_install_lacks() -> None:
    bundle = await exported()
    here = target(tools={("rss.read", 1), *MEMORY}, catalogue=NodeKindCatalogue([]))
    preview = await here.transfers.preview_import(context(), bundle)
    assert ("tool", "gmail.send@1") in [(one.kind, one.ref) for one in preview.missing]
    assert "agent.published@1" in {one.ref for one in preview.missing if one.kind == "node_kind"}


async def test_a_tool_at_another_version_is_missing_at_that_version() -> None:
    bundle = await exported()
    here = target(tools={("rss.read", 2), ("gmail.send", 1), *MEMORY})
    preview = await here.transfers.preview_import(context(), bundle)
    assert [(one.kind, one.ref) for one in preview.missing] == [("tool", "rss.read@1")]


# ------------------------------------------------------------------ the import


async def test_the_import_creates_a_draft_for_everything_and_fills_each_in() -> None:
    bundle = await exported()
    here = target()
    connections, models = answers(bundle)
    made = await here.transfers.import_definitions(context(), bundle, connections, models)
    assert [one.name for one in made.agents] == ["feed reader", "aide"]
    assert [one.name for one in made.workflows] == ["daily news", "tell me it broke"]
    # Every draft was created before any was filled in, so a reference between two of them could
    # be written at all.
    assert len(here.agents.created) == 2 and len(here.workflows.created) == 2
    assert set(here.agents.written) == set(here.agents.created)
    assert set(here.workflows.written) == set(here.workflows.created)
    by_name = {one.name: one.agent_id for one in made.agents}
    reader = here.agents.written[by_name["feed reader"]]
    assert reader.child_agents == [by_name["aide"]]
    assert reader.connections == [MY_GMAIL]
    daily = {one.name: one.workflow_id for one in made.workflows}["daily news"]
    graph = here.workflows.written[daily].graph
    assert graph is not None
    settings = {node.id: node.settings for node in graph.nodes}
    assert settings["read"]["agent_id"] == by_name["feed reader"]
    assert settings["send"]["connection_id"] == MY_GMAIL
    assert here.workflows.deleted == [] and here.agents.deleted == []


async def test_nothing_is_published_and_nothing_that_was_there_is_touched() -> None:
    bundle = await exported()
    before = agent(agent_id="agt_" + "c" * 32, name="already here")
    here = target(agents=FakeAgents([before]), connections=MINE, providers={MY_PROVIDER: "openai"})
    connections, models = answers(bundle)
    await here.transfers.import_definitions(context(), bundle, connections, models)
    assert before.id not in here.agents.written
    assert here.agents.rows[before.id] == before
    assert all(here.agents.rows[one].state == "draft" for one in here.agents.created)


@pytest.mark.parametrize(
    "call", ["create_agent", "update_agent_draft", "create_workflow", "update_workflow_draft"]
)
async def test_an_import_that_fails_at_any_step_leaves_nothing_behind(call: str) -> None:
    bundle = await exported()
    here = target()
    connections, models = answers(bundle)
    broken = here.agents if "agent" in call else here.workflows
    broken.refuse[call] = ApiError("platform.unavailable", status=503)
    with pytest.raises(ApiError, match="platform.unavailable"):
        await here.transfers.import_definitions(context(), bundle, connections, models)
    assert here.agents.live() == [] and here.workflows.live() == []


async def test_a_delete_that_fails_during_the_undo_does_not_hide_the_refusal() -> None:
    """The caller is about to be told the import failed; a second error on the way out would
    report the wrong one. The rows that could not be deleted are logged, not raised."""
    bundle = await exported()
    here = target()
    connections, models = answers(bundle)
    here.workflows.refuse["update_workflow_draft"] = ApiError("platform.unavailable", status=503)
    here.agents.refuse["delete_agent"] = ApiError("agent.referenced", status=409)
    with pytest.raises(ApiError, match="platform.unavailable"):
        await here.transfers.import_definitions(context(), bundle, connections, models)
    assert here.workflows.live() == []  # the workflows did go
    assert len(here.agents.live()) == 2  # and the agents are the operator's to clear


async def test_a_person_who_cannot_create_is_refused_before_anything_is_made() -> None:
    bundle = await exported()
    connections, models = answers(bundle)
    for allowed in ({AGENT_EDIT}, {WORKFLOW_EDIT}, set()):
        here = target(actions=allowed)
        with pytest.raises(ApiError, match="auth.forbidden"):
            await here.transfers.preview_import(context(), bundle)
        with pytest.raises(ApiError, match="auth.forbidden"):
            await here.transfers.import_definitions(context(), bundle, connections, models)
        assert (here.agents.created, here.workflows.created) == ([], [])


async def test_a_file_of_agents_alone_asks_nothing_of_workflow_edit() -> None:
    here = source()
    only = await here.transfers.export_definitions(context(), [HELPER], [])
    there = target(actions={AGENT_EDIT})
    connections, models = answers(only)
    made = await there.transfers.import_definitions(context(), only, connections, models)
    assert [one.name for one in made.agents] == ["aide"] and made.workflows == []
    assert WORKFLOW_EDIT not in there.m01.asked


async def test_a_missing_tool_refuses_the_import_with_m05s_own_code() -> None:
    bundle = await exported()
    here = target(tools={("rss.read", 1), *MEMORY})
    connections, models = answers(bundle)
    with pytest.raises(ApiError) as caught:
        await here.transfers.import_definitions(context(), bundle, connections, models)
    assert caught.value.code == "tool.version_not_found" and caught.value.status == 404
    assert [one["ref"] for one in caught.value.details["missing"]] == ["gmail.send@1"]
    assert (here.agents.created, here.workflows.created) == ([], [])


async def test_a_missing_step_kind_refuses_the_import_with_m08s_own_code() -> None:
    bundle = await exported()
    here = target(catalogue=NodeKindCatalogue([]))
    connections, models = answers(bundle)
    with pytest.raises(ApiError) as caught:
        await here.transfers.import_definitions(context(), bundle, connections, models)
    assert caught.value.code == "workflow.node_kind_not_found" and caught.value.status == 400
    assert (here.agents.created, here.workflows.created) == ([], [])


async def test_a_connection_of_the_wrong_kind_is_refused() -> None:
    bundle = await exported()
    here = target()
    connections, models = answers(bundle)
    with pytest.raises(ApiError) as caught:
        await here.transfers.import_definitions(
            context(), bundle, {**connections, "gmail": MY_GITHUB}, models
        )
    assert caught.value.details == {
        "field": "connections",
        "reason": "connection_kind",
        "name": "gmail",
        "expected": "gmail",
    }
    assert (here.agents.created, here.workflows.created) == ([], [])


async def test_a_connection_the_caller_may_not_use_is_m05s_refusal() -> None:
    bundle = await exported()
    here = target()
    here.connections.usable = {MY_GITHUB}
    connections, models = answers(bundle)
    with pytest.raises(ApiError, match="connection.use_forbidden"):
        await here.transfers.import_definitions(context(), bundle, connections, models)
    assert (here.agents.created, here.workflows.created) == ([], [])


async def test_a_provider_this_workspace_does_not_have_is_refused() -> None:
    bundle = await exported()
    here = target(providers={})
    connections, models = answers(bundle)
    with pytest.raises(ApiError) as caught:
        await here.transfers.import_definitions(context(), bundle, connections, models)
    assert caught.value.code == "provider.not_found"
    assert (here.agents.created, here.workflows.created) == ([], [])


# ------------------------------------------------------------------ who may ask at all


@pytest.mark.parametrize("credential", ["run", "job", "delegation"])
async def test_only_a_person_or_their_key_may_export_or_import(credential: str) -> None:
    bundle = await exported()
    here = target()
    ctx = context(credential)  # type: ignore[arg-type]
    for call in (
        here.transfers.export_definitions(ctx, [], [NEWSLETTER_ID]),
        here.transfers.preview_import(ctx, bundle),
        here.transfers.import_definitions(ctx, bundle, {}, {}),
    ):
        with pytest.raises(ApiError, match="auth.credential_kind_not_accepted"):
            await call


async def test_an_api_key_of_the_person_may() -> None:
    here = source()
    bundle = await here.transfers.export_definitions(context("api_key"), [], [NEWSLETTER_ID])
    assert bundle.workflows != []


async def test_asking_for_nothing_is_refused() -> None:
    here = source()
    with pytest.raises(ApiError) as caught:
        await here.transfers.export_definitions(context(), [], [])
    assert caught.value.details == {"field": "agent_ids", "reason": "required"}


async def test_the_error_workflow_is_taken_too() -> None:
    """The file's reason for holding ``tell me it broke`` is both the sub-workflow node and the
    error workflow setting; with the node gone it is still taken."""
    here = source()
    daily = here.workflows.rows[NEWSLETTER_ID]
    without = daily.model_copy(
        update={
            "graph": daily.graph.model_copy(
                update={
                    "nodes": [n for n in daily.graph.nodes if n.id != "also"],
                    "edges": [e for e in daily.graph.edges if e.to_node != "also"],
                }
            )
        }
    )
    here.workflows.rows[NEWSLETTER_ID] = without
    bundle = await here.transfers.export_definitions(context(), [], [NEWSLETTER_ID])
    assert [w.name for w in bundle.workflows] == ["daily news", "tell me it broke"]
    assert bundle.workflows[0].settings.error_workflow_id == "tell me it broke"
    assert CHILD_WORKFLOW not in str(bundle.model_dump(mode="json"))
    assert READER in here.agents.rows  # and the source is untouched
