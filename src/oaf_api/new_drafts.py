# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Create a set of agent and workflow drafts through the normal calls, or none (oaf-api#98).

Two callers need the same thing: the starters (oaf-api#92) create an agent or two and then a
workflow that points at them, and the definition import (oaf-api#98) creates whatever one file
holds. Both must leave **nothing** behind when a later part fails, and both must create through
M6's and M8's own public calls under the caller's own credential, so permissions, edit locks,
audit and events are the caller's and not this module's.

**Why the drafts are created before any of them is filled in.** The things in one batch refer to
each other -- a workflow node names an agent, an agent names a child agent, a workflow names a
sub-workflow or an error workflow -- and a reference can only be written once the thing it names
has an id. So every draft is created first, bare, and then each is filled in with a change built
from the ids the creates handed back. That also makes a cycle (two workflows each naming the
other as its error workflow) ordinary rather than impossible, which ordering the creates could
not do.

**M6 and M8 each commit their own transaction**, so there is no one transaction to roll back:
when a later part fails, what was already created is deleted again, newest first. A delete that
itself fails is logged and the rest go on -- the caller is about to be told the batch failed, and
hiding that behind a second error would be worse than leaving one row to the operator.
"""

import logging
from collections.abc import Callable, Sequence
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
        self, ctx: TenantContext, name: str, specialisation: str | None, *, language: str = "en"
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


@dataclass(frozen=True)
class DraftAgent:
    """One agent to create. ``change`` is called with the ids of **every** draft of the batch, so
    it can resolve a child agent to the id it was just given."""

    key: str
    name: str
    change: Callable[[Made], AgentDraftChange]
    specialisation: str | None = None


@dataclass(frozen=True)
class DraftWorkflow:
    """One workflow to create. ``draft`` is called with the ids of every draft of the batch."""

    key: str
    name: str
    description: str
    draft: Callable[[Made], WorkflowDraftChange]


async def create_drafts(
    agents: Agents,
    workflows: Workflows,
    ctx: TenantContext,
    new_agents: Sequence[DraftAgent] = (),
    new_workflows: Sequence[DraftWorkflow] = (),
) -> Made:
    """Create every draft and fill each one in, or create none and raise what refused.

    Nothing is published and nothing that already exists is touched: every call is a create or a
    draft write of something this call made, under the caller's credential and under the edit lock
    each create hands its creator.
    """
    made = Made()
    created_agents: list[str] = []
    created_workflows: list[str] = []
    try:
        drafted: dict[str, Agent] = {}
        for new_agent in new_agents:
            agent = await agents.create_agent(ctx, new_agent.name, new_agent.specialisation)
            created_agents.append(agent.id)
            made.agents[new_agent.key] = agent.id
            drafted[new_agent.key] = agent
        written: dict[str, Workflow] = {}
        for new_workflow in new_workflows:
            workflow = await workflows.create_workflow(
                ctx, new_workflow.name, description=new_workflow.description
            )
            created_workflows.append(workflow.id)
            made.workflows[new_workflow.key] = workflow.id
            written[new_workflow.key] = workflow
        for new_agent in new_agents:
            agent = drafted[new_agent.key]
            await agents.update_agent_draft(ctx, agent.id, agent.revision, new_agent.change(made))
        for new_workflow in new_workflows:
            workflow = written[new_workflow.key]
            await workflows.update_workflow_draft(
                ctx, workflow.id, workflow.revision, new_workflow.draft(made)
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
