# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Lists the starters and uses one (oaf-api#92).

It owns no table. It creates through M6 and M8 under the caller's own credential, so permissions,
edit locks, audit and events are theirs.
"""

import logging
from typing import Any, Protocol

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m04_providers import ModelDefaults
from oaf_kernel.contracts.m08_workflows import WorkflowGraph, WorkflowSettings
from oaf_kernel.errors import ApiError

from oaf_api.m06_agents.types import Agent, AgentDraftChange, AgentModelChoice
from oaf_api.m08_workflows.types import Workflow
from oaf_api.starters.documents import DOCUMENTS
from oaf_api.starters.lead_research import LEAD_RESEARCH
from oaf_api.starters.newsletter import NEWSLETTER
from oaf_api.starters.seo_check import SEO_CHECK
from oaf_api.starters.types import Language, Starter, StarterPage, StarterSpec, UsedStarter
from oaf_api.starters.values import check_values, refused
from oaf_api.starters.website_csv import WEBSITE_CSV

__all__ = ["STARTERS", "Starters"]

log = logging.getLogger(__name__)

STARTERS: tuple[StarterSpec, ...] = (
    NEWSLETTER,
    WEBSITE_CSV,
    LEAD_RESEARCH,
    SEO_CHECK,
    DOCUMENTS,
)

_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key"})


class Agents(Protocol):
    async def create_agent(
        self, ctx: TenantContext, name: str, specialisation: str | None, *, language: str = "en"
    ) -> Agent: ...

    async def update_agent_draft(
        self, ctx: TenantContext, agent_id: str, if_match: int | None, change: AgentDraftChange
    ) -> Agent: ...

    async def delete_agent(self, ctx: TenantContext, agent_id: str) -> None: ...


class Workflows(Protocol):
    async def create_workflow(
        self,
        ctx: TenantContext,
        name: str,
        *,
        description: str = "",
        graph: WorkflowGraph | None = None,
        settings: WorkflowSettings | None = None,
    ) -> Workflow: ...


class Connections(Protocol):
    async def usable_kinds(
        self, ctx: TenantContext, connection_ids: list[str]
    ) -> dict[str, str]: ...


class Models(Protocol):
    async def get_defaults(self, ctx: TenantContext) -> ModelDefaults: ...


class Starters:
    def __init__(
        self, agents: Agents, workflows: Workflows, connections: Connections, models: Models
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
        self, ctx: TenantContext, slug: str, values: dict[str, Any], language: Language
    ) -> UsedStarter:
        """Create the starter's drafts, or none: M6 and M8 each commit their own transaction, so
        when a later part fails the agents already made are deleted again."""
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
        made: dict[str, str] = {}
        try:
            for key, draft in built.agents.items():
                agent = await self._agents.create_agent(ctx, draft.name, None)
                made[key] = agent.id
                await self._agents.update_agent_draft(ctx, agent.id, agent.revision, draft.change)
            workflow = None
            if built.graph is not None:
                workflow = await self._workflows.create_workflow(
                    ctx,
                    built.name,
                    description=built.description,
                    graph=built.graph(made),
                    settings=built.settings,
                )
        except BaseException:
            await self._undo(ctx, list(made.values()))
            raise
        return UsedStarter(
            workflow_id=None if workflow is None else workflow.id, agent_ids=list(made.values())
        )

    async def _undo(self, ctx: TenantContext, agent_ids: list[str]) -> None:
        for agent_id in agent_ids:
            try:
                await self._agents.delete_agent(ctx, agent_id)
            except Exception:
                log.exception("a starter's unfinished agent %s could not be deleted", agent_id)
