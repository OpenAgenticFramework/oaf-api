# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Lists the starters and uses one (oaf-api#92).

It owns no table. It creates through M6 and M8 under the caller's own credential, so permissions,
edit locks, audit and events are theirs.

The creating itself is ``oaf_api.new_drafts``, shared with the definition import (oaf-api#98):
every draft of the batch is created, then each is filled in, and when a later part fails what was
already created is deleted again. An agent the caller already has, the same as the one a starter's
workflow needs, is used instead of making it again (``oaf_api.starters.reuse``).
"""

import logging
from collections.abc import Callable
from dataclasses import replace
from typing import Any, Protocol

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m04_providers import ModelDefaults
from oaf_kernel.contracts.m05_tools import (
    RESTRICTED_CONNECTION_KINDS,
    AssignmentTarget,
    ConnectionAssignment,
)
from oaf_kernel.errors import ApiError

from oaf_api.m06_agents.types import Agent, AgentDraftChange, AgentModelChoice
from oaf_api.m08_workflows.types import WorkflowDraftChange
from oaf_api.new_drafts import Agents, DraftAgent, DraftWorkflow, Made, Workflows, create_drafts
from oaf_api.starters.competitor_watch import COMPETITOR_WATCH
from oaf_api.starters.documents import DOCUMENTS
from oaf_api.starters.lead_finder import LEAD_FINDER
from oaf_api.starters.lead_research import LEAD_RESEARCH
from oaf_api.starters.market_research import MARKET_RESEARCH
from oaf_api.starters.newsletter import NEWSLETTER
from oaf_api.starters.reuse import Catalogue, find_same
from oaf_api.starters.seo_check import SEO_CHECK
from oaf_api.starters.types import (
    Built,
    Language,
    Starter,
    StarterPage,
    StarterSpec,
    UsedAgent,
    UsedStarter,
)
from oaf_api.starters.values import check_values, refused
from oaf_api.starters.website_csv import WEBSITE_CSV

__all__ = ["STARTERS", "Starters"]

log = logging.getLogger(__name__)

STARTERS: tuple[StarterSpec, ...] = (
    NEWSLETTER,
    COMPETITOR_WATCH,
    WEBSITE_CSV,
    LEAD_FINDER,
    MARKET_RESEARCH,
    LEAD_RESEARCH,
    SEO_CHECK,
    DOCUMENTS,
)

_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key"})

#: The one key the starter's workflow is listed under: a starter makes at most one.
_WORKFLOW = "workflow"


def _ready(change: AgentDraftChange) -> Callable[[Made], AgentDraftChange]:
    """A starter's agent change is already built: it names no id of the batch."""
    return lambda _made: change


def _graph_of(built: Built) -> Callable[[Made], WorkflowDraftChange]:
    """A starter's graph, which does name the ids of the agents the batch just created."""
    assert built.graph is not None
    graph = built.graph
    return lambda made: WorkflowDraftChange(graph=graph(made.agents), settings=built.settings)


class AgentCalls(Agents, Catalogue, Protocol):
    """The M6 calls the starters make."""


class Connections(Protocol):
    async def usable_kinds(
        self, ctx: TenantContext, connection_ids: list[str]
    ) -> dict[str, str]: ...

    async def assign_connection(
        self, ctx: TenantContext, connection_id: str, target: AssignmentTarget
    ) -> ConnectionAssignment: ...


class Models(Protocol):
    async def get_defaults(self, ctx: TenantContext) -> ModelDefaults: ...


class Starters:
    def __init__(
        self, agents: AgentCalls, workflows: Workflows, connections: Connections, models: Models
    ) -> None:
        self._models = models
        self._agents = agents
        self._workflows = workflows
        self._connections = connections

    @staticmethod
    def _admit(ctx: TenantContext) -> None:
        if ctx.credential not in _KINDS:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    @staticmethod
    def _find(slug: str) -> StarterSpec:
        for spec in STARTERS:
            if spec.starter.slug == slug:
                return spec
        raise ApiError("request.not_found", status=404)

    async def list_starters(self, ctx: TenantContext) -> StarterPage:
        self._admit(ctx)
        return StarterPage(items=[spec.starter for spec in STARTERS])

    async def get_starter(self, ctx: TenantContext, slug: str) -> Starter:
        self._admit(ctx)
        return self._find(slug).starter

    async def _kinds(
        self, ctx: TenantContext, starter: Starter, values: dict[str, Any]
    ) -> dict[str, str]:
        """The kind of each connection picked, refused when it is not one the field takes."""
        kinds: dict[str, str] = {}
        for field in starter.fields:
            picked = values[field.name] if field.kind == "connection" else None
            if picked is None:
                continue
            kind = (await self._connections.usable_kinds(ctx, [picked]))[picked]
            if kind not in field.connection_kinds:
                raise refused(field.name, "connection_kind")
            kinds[field.name] = kind
        return kinds

    async def use_starter(
        self,
        ctx: TenantContext,
        slug: str,
        values: dict[str, Any],
        language: Language,
        avatar_seed: str | None = None,
    ) -> UsedStarter:
        """Create the starter's drafts, deleting what was made when a later part fails
        (``oaf_api.new_drafts``, whose docstring says what that does and does not promise).

        ``avatar_seed`` is the robot the person picked in the form, for a starter that makes
        exactly one agent; it is ignored when the call makes several (or none), whose robots
        ``createAgent`` picks one by one."""
        self._admit(ctx)
        spec = self._find(slug)
        checked = check_values(spec.starter, values)
        kinds = await self._kinds(ctx, spec.starter, checked)
        defaults = await self._models.get_defaults(ctx)
        default = defaults.new_agent_model or defaults.assistant_model
        if default is None:
            raise refused("model", "no_default_model")
        model = AgentModelChoice(provider_id=default.provider_id, model_name=default.model_name)
        user_id = ctx.actor.id if ctx.actor.kind == "user" else None
        built = spec.build(checked, kinds, model, language, user_id)
        # A starter that is an agent alone was asked for that agent, so it always makes one.
        existing = {} if built.graph is None else await self._existing(ctx, built)
        new_agents = [
            DraftAgent(key=key, name=draft.name, change=_ready(draft.change))
            for key, draft in built.agents.items()
            if key not in existing
        ]
        if avatar_seed is not None and len(new_agents) == 1:
            new_agents = [replace(new_agents[0], avatar_seed=avatar_seed)]
        new_workflows: list[DraftWorkflow] = []
        if built.graph is not None:
            new_workflows.append(
                DraftWorkflow(
                    key=_WORKFLOW,
                    name=built.name,
                    description=built.description,
                    draft=_graph_of(built),
                    # A starter makes at most one workflow, so its graph names no other: the
                    # create carries it, exactly as this call did before ``new_drafts`` existed.
                    names_a_workflow=False,
                )
            )
        made: Made = await create_drafts(
            self._agents,
            self._workflows,
            ctx,
            new_agents,
            new_workflows,
            existing={key: agent.id for key, agent in existing.items()},
        )
        workflow_id = made.workflows.get(_WORKFLOW)
        if workflow_id is not None:
            restricted = [n for n, kind in kinds.items() if kind in RESTRICTED_CONNECTION_KINDS]
            await self._assign(ctx, [checked[name] for name in restricted], workflow_id)
        used = [
            UsedAgent(
                id=agent.id,
                name=agent.name,
                state=agent.state,
                reused=True,
                avatar_seed=agent.avatar_seed,
            )
            if (agent := existing.get(key)) is not None
            else UsedAgent(
                id=made.agents[key],
                name=draft.name,
                state="draft",
                reused=False,
                avatar_seed=made.seeds[key],
            )
            for key, draft in built.agents.items()
        ]
        return UsedStarter(
            workflow_id=workflow_id, agent_ids=[agent.id for agent in used], agents=used
        )

    async def _existing(self, ctx: TenantContext, built: Built) -> dict[str, Agent]:
        """The caller's agents this starter can use as they are, by their key."""
        found: dict[str, Agent] = {}
        for key, draft in built.agents.items():
            called = draft.name.removeprefix(built.name) or draft.name
            agent = await find_same(self._agents, ctx, called, draft.change)
            if agent is not None:
                found[key] = agent
        return found

    async def _assign(
        self, ctx: TenantContext, connection_ids: list[str], workflow_id: str
    ) -> None:
        """Let the new workflow use the keys the person picked for it. Only a key's creator or an
        admin may. Whatever stops it, the drafts stand: the test of the workflow says what is
        missing, and the person can allow it on the connection's page."""
        target = AssignmentTarget(target_kind="workflow", target_id=workflow_id)
        for connection_id in connection_ids:
            try:
                await self._connections.assign_connection(ctx, connection_id, target)
            except ApiError as refused_by_tools:
                log.info("a starter's connection was not assigned: %s", refused_by_tools.code)
            except Exception as failed:
                log.warning("a starter's connection was not assigned (%s)", type(failed).__name__)
