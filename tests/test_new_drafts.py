# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Creating a batch of drafts, or deleting what was created (oaf-api#98).

``oaf_api.new_drafts`` is shared by the starters (oaf-api#92) and the definition import, so its
two shapes are measured here rather than through either caller: the **one-call** create for a
batch whose workflows name no other workflow of the batch, which is what a starter does and what
it did before this module existed, and the **two-phase** create for a batch whose workflows may,
which is what makes two workflows naming each other possible at all.
"""

from dataclasses import replace
from typing import Any

import pytest
from oaf_kernel.contracts.m08_workflows import (
    Node,
    NodeKindRef,
    Position,
    WorkflowGraph,
    WorkflowSettings,
)
from oaf_kernel.errors import ApiError

from oaf_api.m06_agents.types import AgentDraftChange
from oaf_api.m08_workflows.types import WorkflowDraftChange
from oaf_api.new_drafts import DraftAgent, DraftWorkflow, Made, create_drafts
from tests.transfer.fakes import FakeAgents, FakeWorkflows, context


def a_node(workflow_id: str) -> Node:
    return Node(
        id="also",
        kind=NodeKindRef(slug="logic.subworkflow", version=1),
        settings={"workflow_id": workflow_id},
        position=Position(x=0, y=0),
        mode="all_items",
    )


def agent_named(key: str, uses: str | None = None) -> DraftAgent:
    def change(made: Made) -> AgentDraftChange:
        return AgentDraftChange(
            prompt=f"I am {key}", child_agents=[] if uses is None else [made.agents[uses]]
        )

    return DraftAgent(key=key, name=key, change=change)


def workflow_named(key: str, *, uses: str | None = None, names_a_workflow: bool) -> DraftWorkflow:
    def draft(made: Made) -> WorkflowDraftChange:
        nodes = [] if uses is None else [a_node(made.workflows[uses])]
        return WorkflowDraftChange(
            graph=WorkflowGraph(nodes=nodes), settings=WorkflowSettings(vars={"who": key})
        )

    return DraftWorkflow(
        key=key,
        name=key,
        description=key,
        draft=draft,
        names_a_workflow=names_a_workflow,
    )


class Spy(FakeWorkflows):
    """``FakeWorkflows``, recording what each create was handed."""

    def __init__(self) -> None:
        super().__init__()
        self.create_args: list[tuple[WorkflowGraph | None, WorkflowSettings | None]] = []

    async def create_workflow(  # type: ignore[override]
        self,
        ctx: Any,
        name: str,
        *,
        description: str = "",
        graph: WorkflowGraph | None = None,
        settings: WorkflowSettings | None = None,
    ) -> Any:
        self.create_args.append((graph, settings))
        return await super().create_workflow(
            ctx, name, description=description, graph=graph, settings=settings
        )


async def test_a_workflow_naming_no_other_workflow_is_created_whole_in_one_call() -> None:
    """One row, one event, revision 1 -- what a starter's single workflow got before this module
    existed. A second write would move the revision and add an audit entry for nothing."""
    agents, workflows = FakeAgents(), Spy()
    made = await create_drafts(
        agents,
        workflows,
        context(),
        [agent_named("reader")],
        [workflow_named("daily", names_a_workflow=False)],
    )
    (graph, settings) = workflows.create_args[0]
    assert graph is not None and settings is not None and settings.vars == {"who": "daily"}
    assert workflows.written == {}  # no draft write at all
    assert workflows.rows[made.workflows["daily"]].revision == 1


async def test_a_workflow_that_may_name_another_is_created_bare_and_written_after() -> None:
    agents, workflows = FakeAgents(), Spy()
    made = await create_drafts(
        agents,
        workflows,
        context(),
        [],
        [
            workflow_named("first", uses="second", names_a_workflow=True),
            workflow_named("second", uses="first", names_a_workflow=True),
        ],
    )
    assert workflows.create_args == [(None, None), (None, None)]
    assert set(workflows.written) == set(made.workflows.values())
    # The cycle resolved: each names the other's new id. Ordering the creates could not do this.
    first = workflows.written[made.workflows["first"]].graph
    second = workflows.written[made.workflows["second"]].graph
    assert first is not None and second is not None
    assert first.nodes[0].settings["workflow_id"] == made.workflows["second"]
    assert second.nodes[0].settings["workflow_id"] == made.workflows["first"]


async def test_a_picked_robot_reaches_create_and_every_robot_given_is_answered() -> None:
    """A starter's picked robot goes to ``createAgent``; an agent with none gets what
    ``createAgent`` chose (imports and workflow templates), and ``Made.seeds`` says each."""
    agents, workflows = FakeAgents(), FakeWorkflows()
    picked = "rbt_" + "a" * 16
    made = await create_drafts(
        agents,
        workflows,
        context(),
        [replace(agent_named("one"), avatar_seed=picked), agent_named("two")],
    )
    assert made.seeds["one"] == picked
    assert made.seeds["two"] == agents.rows[made.agents["two"]].avatar_seed
    assert made.seeds["two"] != picked


async def test_every_agent_exists_before_any_is_filled_in() -> None:
    """Two agents naming each other as a child: neither change can be written until both have an
    id, which is the whole reason the creates come first."""
    agents, workflows = FakeAgents(), FakeWorkflows()
    made = await create_drafts(
        agents,
        workflows,
        context(),
        [agent_named("one", uses="two"), agent_named("two", uses="one")],
    )
    assert agents.written[made.agents["one"]].child_agents == [made.agents["two"]]
    assert agents.written[made.agents["two"]].child_agents == [made.agents["one"]]


@pytest.mark.parametrize(
    "call", ["create_agent", "update_agent_draft", "create_workflow", "update_workflow_draft"]
)
async def test_a_failure_at_any_step_deletes_what_was_created(call: str) -> None:
    agents, workflows = FakeAgents(), FakeWorkflows()
    broken = agents if "agent" in call else workflows
    broken.refuse[call] = ApiError("platform.unavailable", status=503)
    with pytest.raises(ApiError, match="platform.unavailable"):
        await create_drafts(
            agents,
            workflows,
            context(),
            [agent_named("one")],
            [workflow_named("daily", names_a_workflow=True)],
        )
    assert agents.live() == [] and workflows.live() == []


async def test_the_workflows_go_before_the_agents() -> None:
    """The reverse of the creates, and the order a reader expects; neither order can be refused
    for a draft nobody has published.

    Measured off **one shared list**, because two per-module lists cannot answer a question about
    the order of one against the other -- a test that counted one entry in each would pass with
    the order the other way round.
    """
    order: list[str] = []
    agents, workflows = FakeAgents(log=order), FakeWorkflows(log=order)
    workflows.refuse["update_workflow_draft"] = ApiError("platform.unavailable", status=503)
    with pytest.raises(ApiError):
        await create_drafts(
            agents,
            workflows,
            context(),
            [agent_named("one"), agent_named("two")],
            [workflow_named("daily", names_a_workflow=True)],
        )
    assert order == ["delete_workflow", "delete_agent", "delete_agent"]


async def test_a_delete_that_refuses_is_logged_and_the_first_error_is_the_one_raised(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """What the undo does **not** promise, measured rather than only written down: the caller is
    told what refused the batch, and a row the platform would not delete is in the log."""
    agents, workflows = FakeAgents(), FakeWorkflows()
    workflows.refuse["update_workflow_draft"] = ApiError("platform.unavailable", status=503)
    agents.refuse["delete_agent"] = ApiError("agent.referenced", status=409)
    with caplog.at_level("ERROR"):
        with pytest.raises(ApiError) as caught:
            await create_drafts(
                agents,
                workflows,
                context(),
                [agent_named("one")],
                [workflow_named("daily", names_a_workflow=True)],
            )
    assert caught.value.code == "platform.unavailable"  # not the delete's code
    assert workflows.live() == []
    assert len(agents.live()) == 1
    assert "could not be deleted" in caplog.text
