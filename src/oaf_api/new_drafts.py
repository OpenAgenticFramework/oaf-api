# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Create a set of agent and workflow drafts through the normal calls, or none (oaf-api#98).

Two callers need the same thing: the starters (oaf-api#92) create an agent or two and then a
workflow that points at them, and the definition import (oaf-api#98) creates whatever one file
holds. Both must leave **nothing** behind when a later part fails, and both must create through
M6's and M8's own public calls under the caller's own credential, so permissions, edit locks,
audit and events are the caller's and not this module's.

**Why the drafts are created before any of them is filled in.** The things in one batch can refer
to each other -- a workflow node names an agent, an agent names a child agent, a workflow names a
sub-workflow or an error workflow -- and a reference can only be written once the thing it names
has an id. So every draft is created first, bare, and then each is filled in with a change built
from the ids the creates handed back. That also makes a cycle (two workflows each naming the
other as its error workflow) ordinary rather than impossible, which ordering the creates could
not do.

**M6 and M8 each commit their own transaction**, so there is no one transaction to roll back:
when a later part fails, what was already created is deleted again, newest first.

**What that undo does not promise.** A delete that itself fails is logged and the rest go on, and
the caller is told what refused the batch, not what refused the cleanup: hiding the first error
behind a second would send whoever reads it to the wrong place. So "nothing is left behind" holds
whenever the deletes succeed, which for a draft nobody has published is every case but a database
that has just stopped answering -- and when one does not, the row is a draft of the caller's own
that they can delete, and the failure is in the log as ``an unfinished batch's ... could not be
deleted``. The alternative, retrying or raising from the cleanup, trades a stray draft for an
error that names the wrong cause.
"""

import logging
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m08_workflows import WorkflowGraph, WorkflowSettings

from oaf_api.m06_agents.types import Agent, AgentDraftChange
from oaf_api.m08_workflows.types import Workflow, WorkflowDraftChange

__all__ = [
    "Agents",
    "DraftAgent",
    "DraftWorkflow",
    "Made",
    "Workflows",
    "create_drafts",
]

log = logging.getLogger(__name__)


class Agents(Protocol):
    """The M6 calls this module makes: the public ones, nothing in-process."""

    async def create_agent(
        self,
        ctx: TenantContext,
        name: str,
        specialisation: str | None,
        *,
        language: str = "en",
        avatar_seed: str | None = None,
    ) -> Agent: ...

    async def update_agent_draft(
        self, ctx: TenantContext, agent_id: str, if_match: int | None, change: AgentDraftChange
    ) -> Agent: ...

    async def delete_agent(self, ctx: TenantContext, agent_id: str) -> None: ...


class Workflows(Protocol):
    """The M8 calls this module makes: the public ones, nothing in-process."""

    async def create_workflow(
        self,
        ctx: TenantContext,
        name: str,
        *,
        description: str = "",
        graph: WorkflowGraph | None = None,
        settings: WorkflowSettings | None = None,
    ) -> Workflow: ...

    async def update_workflow_draft(
        self,
        ctx: TenantContext,
        workflow_id: str,
        if_match: int | None,
        change: WorkflowDraftChange,
    ) -> Workflow: ...

    async def delete_workflow(self, ctx: TenantContext, workflow_id: str) -> None: ...


@dataclass(frozen=True)
class Made:
    """The ids the creates handed back, by the key each draft was listed under."""

    agents: dict[str, str] = field(default_factory=dict)
    workflows: dict[str, str] = field(default_factory=dict)
    #: The robot seed each agent this batch created was given, by key (``createAgent``'s answer).
    seeds: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class DraftAgent:
    """One agent to create. ``change`` is called with the ids of **every** draft of the batch, so
    it can resolve a child agent to the id it was just given."""

    key: str
    name: str
    change: Callable[[Made], AgentDraftChange]
    specialisation: str | None = None
    #: The robot the person picked for it, if any. ``createAgent`` keeps it when it is free and
    #: picks a free one otherwise; with none it picks one (imports, workflow templates).
    avatar_seed: str | None = None


@dataclass(frozen=True)
class DraftWorkflow:
    """One workflow to create. ``draft`` is called with the ids of every draft of the batch.

    ``names_a_workflow`` is whether the graph or the settings may refer to **another workflow of
    this batch** -- a sub-workflow node, or the error workflow. When they cannot, the create
    carries the graph and there is no second write: one row, one event, revision 1, which is what
    a caller that makes a single workflow (the starters) did before this module existed. When they
    can, the workflow is created bare and written once every workflow has an id, which is what
    makes two workflows naming each other possible at all.
    """

    key: str
    name: str
    description: str
    draft: Callable[[Made], WorkflowDraftChange]
    names_a_workflow: bool = True


async def create_drafts(
    agents: Agents,
    workflows: Workflows,
    ctx: TenantContext,
    new_agents: Sequence[DraftAgent] = (),
    new_workflows: Sequence[DraftWorkflow] = (),
    existing: Mapping[str, str] | None = None,
) -> Made:
    """Create every draft and fill each one in, or delete what was created and raise what refused.

    Nothing is published and nothing that already exists is touched: every call is a create or a
    draft write of something this call made, under the caller's credential and under the edit lock
    each create hands its creator. On failure the deletes are best effort; the module docstring
    says exactly what that does and does not promise.

    ``existing`` is agents that are there already, by the key a workflow of the batch names them
    by. They are only referred to: never written, and never deleted on failure.
    """
    made = Made(agents=dict(existing or {}))
    created_agents: list[str] = []
    created_workflows: list[str] = []
    try:
        drafted: dict[str, Agent] = {}
        for new_agent in new_agents:
            agent = await agents.create_agent(
                ctx, new_agent.name, new_agent.specialisation, avatar_seed=new_agent.avatar_seed
            )
            created_agents.append(agent.id)
            made.agents[new_agent.key] = agent.id
            made.seeds[new_agent.key] = agent.avatar_seed
            drafted[new_agent.key] = agent
        for new_agent in new_agents:
            agent = drafted[new_agent.key]
            await agents.update_agent_draft(ctx, agent.id, agent.revision, new_agent.change(made))
        # Every agent now has an id, so a workflow that names no other workflow of the batch can
        # be created whole (``DraftWorkflow.names_a_workflow``). The rest are created bare and
        # written once every workflow has one.
        by_key = {one.key: one for one in new_workflows}
        written: dict[str, Workflow] = {}
        for new_workflow in new_workflows:
            whole = None if new_workflow.names_a_workflow else new_workflow.draft(made)
            workflow = await workflows.create_workflow(
                ctx,
                new_workflow.name,
                description=new_workflow.description,
                graph=None if whole is None else whole.graph,
                settings=None if whole is None else whole.settings,
            )
            created_workflows.append(workflow.id)
            made.workflows[new_workflow.key] = workflow.id
            if whole is None:
                written[new_workflow.key] = workflow
        for key, bare in written.items():
            await workflows.update_workflow_draft(
                ctx, bare.id, bare.revision, by_key[key].draft(made)
            )
    except BaseException:
        await _undo(agents, workflows, ctx, created_agents, created_workflows)
        raise
    return made


async def _undo(
    agents: Agents,
    workflows: Workflows,
    ctx: TenantContext,
    agent_ids: Sequence[str],
    workflow_ids: Sequence[str],
) -> None:
    """Delete what this batch created, workflows first: a workflow's draft may name an agent of
    the same batch, and only a **published** version pins one, so neither order can be refused --
    this one is still the order that reads as the reverse of the creates."""
    for workflow_id in reversed(workflow_ids):
        try:
            await workflows.delete_workflow(ctx, workflow_id)
        except Exception:
            log.exception("an unfinished batch's workflow %s could not be deleted", workflow_id)
    for agent_id in reversed(agent_ids):
        try:
            await agents.delete_agent(ctx, agent_id)
        except Exception:
            log.exception("an unfinished batch's agent %s could not be deleted", agent_id)
