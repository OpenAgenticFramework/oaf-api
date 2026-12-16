# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The API layer's read of an assignment's target (M05 *Amendments (2026-11-29,
OpenAgenticFramework#671)* items 7 and 8).

``listTargetConnections`` lists the connections assigned to an agent or workflow **or named by its
draft or live version**, and answers ``connection.assign_target_not_found`` for a target the caller
may not read. Whether the caller may read the target, and what it names, are M6's and M8's answers,
read here through their own reads under the caller's credential (``getAgent``,
``getAgentVersion``, ``getWorkflow``, ``getWorkflowVersion``). M5 depends on neither module, so the
process hands M5 this object (``PostgresConnections.use_targets``); it lives outside both module
packages for the same reason.

Every refusal of the target read -- unknown, another tenant's, one the caller may not read -- is
the one answer ``connection.assign_target_not_found``. Any other failure passes through: a read
that could not be made is never "names nothing".

``connection_users`` (oaf-ui#138) reads the other way round: which agents and workflows name a
connection, for ``getConnection``'s ``used_by``.

Release 2 (slice 1c) adds ``check_assignable`` for ``assignConnection`` and ``assign_to``: the same
read, then whether the caller may **edit** the target, which is M1's ``agent.edit`` or
``workflow.edit`` on it, the action M6 and M8 check before any draft change
(``connection.assign_forbidden`` otherwise).
"""

from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m05_tools import AssignmentTarget
from oaf_kernel.errors import ApiError
from pydantic import ValidationError

from oaf_api.m05_tools.types import ConnectionUsage, ConnectionUser
from oaf_api.m06_agents.types import GitSetting
from oaf_api.m08_workflows.publish import connection_ids

__all__ = ["AgentWorkflowTargets"]

#: The refusals of M6's and M8's reads that mean "no such target for this caller".
_HIDDEN = frozenset(
    {
        "agent.not_found",
        "agent.version_not_found",
        "workflow.not_found",
        "workflow.version_not_found",
        "auth.forbidden",
        "request.bad_id",
    }
)


class AgentReads(Protocol):
    async def get_agent(self, ctx: TenantContext, agent_id: str) -> Any: ...

    async def get_version(self, ctx: TenantContext, agent_id: str, version: int) -> Any: ...

    async def agents_naming_connection(
        self, ctx: TenantContext, connection_id: str
    ) -> tuple[list[tuple[str, str]], int]: ...


class WorkflowReads(Protocol):
    async def get_workflow(self, ctx: TenantContext, workflow_id: str) -> Any: ...

    async def get_version(self, ctx: TenantContext, workflow_id: str, version: int) -> Any: ...

    async def workflows_naming_connection(
        self, ctx: TenantContext, connection_id: str
    ) -> tuple[list[tuple[str, str]], int]: ...


#: M6's engine setting that names a repository connection (``m06_agents.service.GIT_SETTING``).
GIT_SETTING = "git"


def _git_connection(settings: Any) -> str | None:
    """The connection a draft's ``git`` engine setting names, read with M6's own model of it
    (``GitSetting``), or ``None`` when the draft has none. A value of another shape names no
    connection here; M6's publish refuses it (``agent.setting_unsupported``)."""
    extras = getattr(settings, "__pydantic_extra__", None) or {}
    if GIT_SETTING not in extras:
        return None
    try:
        return GitSetting.model_validate(extras[GIT_SETTING]).connection_id
    except ValidationError:
        return None


def _not_found() -> ApiError:
    return ApiError("connection.assign_target_not_found", status=404)


class EditAuthorizer(Protocol):
    """M1's ``authorize``, the one call made here."""

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...


class AgentWorkflowTargets:
    """``TargetConnections`` over M6's and M8's services, and M1 for the edit."""

    def __init__(
        self,
        agents: AgentReads | None,
        workflows: WorkflowReads | None,
        authorizer: EditAuthorizer | None = None,
    ) -> None:
        self._agents = agents
        self._workflows = workflows
        self._authorizer = authorizer

    async def check_assignable(self, ctx: TenantContext, target: AssignmentTarget) -> None:
        """The target as the caller may read it -- M6's ``getAgent`` or M8's ``getWorkflow`` under
        their credential, every refusal ``connection.assign_target_not_found`` -- then edit it,
        ``<kind>.edit`` on it (``connection.assign_forbidden``). Any other failure passes
        through."""
        await self.named_connections(ctx, target)
        if self._authorizer is None:
            raise ApiError("platform.unavailable", status=503)
        ref = TargetRef(kind=target.target_kind, id=target.target_id)
        try:
            await self._authorizer.authorize(ctx, f"{target.target_kind}.edit", Target(ref=ref))
        except ApiError as exc:
            if exc.code == "auth.forbidden":
                raise ApiError("connection.assign_forbidden", status=403) from None
            raise

    async def connection_users(self, ctx: TenantContext, connection_id: str) -> ConnectionUsage:
        """``getConnection``'s ``used_by`` (oaf-ui#138): M6's and M8's own reads of the agents and
        workflows naming the connection, each one statement and one ``filter_authorized`` call
        (a read decision per item) under the caller's credential; the ones the caller may not
        read are only counted (``hidden``). Either module unbound is ``platform.unavailable``: a
        read that could not be made is never "used by nothing"."""
        if self._agents is None or self._workflows is None:
            raise ApiError("platform.unavailable", status=503)
        agents, hidden_agents = await self._agents.agents_naming_connection(ctx, connection_id)
        workflows, hidden_workflows = await self._workflows.workflows_naming_connection(
            ctx, connection_id
        )
        return ConnectionUsage(
            agents=[ConnectionUser(id=i, name=n) for i, n in agents],
            workflows=[ConnectionUser(id=i, name=n) for i, n in workflows],
            hidden=hidden_agents + hidden_workflows,
        )

    async def named_connections(
        self, ctx: TenantContext, target: AssignmentTarget
    ) -> frozenset[str]:
        try:
            if target.target_kind == "agent":
                return await self._agent(ctx, target.target_id)
            return await self._workflow(ctx, target.target_id)
        except ApiError as exc:
            if exc.code in _HIDDEN:
                raise _not_found() from None
            raise

    async def _agent(self, ctx: TenantContext, agent_id: str) -> frozenset[str]:
        if self._agents is None:
            raise ApiError("platform.unavailable", status=503)
        agent = await self._agents.get_agent(ctx, agent_id)
        # The draft's own connections, the connection its ``git`` engine setting names, and
        # everything the live version binds.
        named = set(agent.connections)
        git = _git_connection(agent.engine_settings)
        if git is not None:
            named.add(git)
        if agent.current_version is not None:
            live = await self._agents.get_version(ctx, agent_id, agent.current_version)
            named |= set(live.definition.bound_connection_ids)
        return frozenset(named)

    async def _workflow(self, ctx: TenantContext, workflow_id: str) -> frozenset[str]:
        if self._workflows is None:
            raise ApiError("platform.unavailable", status=503)
        workflow = await self._workflows.get_workflow(ctx, workflow_id)
        named = set(connection_ids(workflow.graph))
        if workflow.published_version is not None:
            live = await self._workflows.get_version(ctx, workflow_id, workflow.published_version)
            named |= set(live.frozen.bound_connections)
        return frozenset(named)
