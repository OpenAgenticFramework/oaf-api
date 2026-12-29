# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6, M8, M5, M4 and M1 as ``Transfers`` calls them, in memory (oaf-api#98).

Why these exist beside ``tests/m08/test_transfer.py``, which uses the real ones on a real
database: the questions this module can answer are about **what the service asks and in what
order** -- the dependency walk, the order of the refusals, that the undo deletes exactly what was
created -- and each is driven by making one call fail, which is awkward against a database and
cheap here. What the real modules do with the calls is the other suite's subject, and nothing
here stands in for it: these fakes make M6's and M8's own refusals, with M6's and M8's codes, and
nothing else.
"""

from collections.abc import Sequence
from datetime import UTC, datetime

from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m05_tools import ToolDescriptor, ToolRef
from oaf_kernel.contracts.m08_workflows import WorkflowGraph, WorkflowSettings
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_api.m06_agents.types import Agent, AgentDraftChange
from oaf_api.m08_workflows.types import Workflow, WorkflowDraftChange

NOW = datetime(2026, 12, 12, 9, 0, tzinfo=UTC)


class FakeAgents:
    """M6's four calls. ``refuse`` makes one of them answer with an ``ApiError``.

    ``log``, when it is given, is a list this fake and ``FakeWorkflows`` **share**: every call
    that writes appends to it, so a test can see the order of two modules' calls against each
    other. Two per-module lists cannot answer that, however many entries each has.
    """

    def __init__(self, known: Sequence[Agent] = (), log: list[str] | None = None) -> None:
        self.log = [] if log is None else log
        self.rows: dict[str, Agent] = {one.id: one for one in known}
        self.created: list[str] = []
        self.written: dict[str, AgentDraftChange] = {}
        self.deleted: list[str] = []
        self.refuse: dict[str, ApiError] = {}
        #: Agent ids this caller may not read, answered as M6 answers a missing one.
        self.hidden: set[str] = set()

    def _maybe_refuse(self, call: str) -> None:
        if call in self.refuse:
            raise self.refuse[call]

    async def get_agent(self, ctx: TenantContext, agent_id: str) -> Agent:
        self._maybe_refuse("get_agent")
        found = self.rows.get(agent_id)
        if found is None or agent_id in self.hidden:
            raise ApiError("agent.not_found", status=404)
        return found

    async def create_agent(
        self,
        ctx: TenantContext,
        name: str,
        specialisation: str | None,
        *,
        language: str = "en",
        avatar_seed: str | None = None,
    ) -> Agent:
        self._maybe_refuse("create_agent")
        agent = Agent(
            id=new_id("agt"),
            name=name,
            avatar_seed=avatar_seed or "rbt_" + "0" * 16,
            specialisation=specialisation,
            prompt="",
            state="draft",
            revision=1,
            created_by="usr_" + "0" * 32,
            created_at=NOW,
            updated_at=NOW,
        )
        self.rows[agent.id] = agent
        self.created.append(agent.id)
        return agent

    async def update_agent_draft(
        self, ctx: TenantContext, agent_id: str, if_match: int | None, change: AgentDraftChange
    ) -> Agent:
        self._maybe_refuse("update_agent_draft")
        self.written[agent_id] = change
        return self.rows[agent_id]

    async def delete_agent(self, ctx: TenantContext, agent_id: str) -> None:
        self.log.append("delete_agent")
        self._maybe_refuse("delete_agent")
        self.deleted.append(agent_id)
        self.rows.pop(agent_id, None)

    def live(self) -> list[str]:
        """What this fake still holds of what it created."""
        return [one for one in self.created if one in self.rows]


class FakeWorkflows:
    """M8's four calls, as ``FakeAgents`` does M6's; ``log`` is the same shared list."""

    def __init__(self, known: Sequence[Workflow] = (), log: list[str] | None = None) -> None:
        self.log = [] if log is None else log
        self.rows: dict[str, Workflow] = {one.id: one for one in known}
        self.created: list[str] = []
        self.written: dict[str, WorkflowDraftChange] = {}
        self.deleted: list[str] = []
        self.refuse: dict[str, ApiError] = {}
        self.hidden: set[str] = set()

    def _maybe_refuse(self, call: str) -> None:
        if call in self.refuse:
            raise self.refuse[call]

    async def get_workflow(self, ctx: TenantContext, workflow_id: str) -> Workflow:
        self._maybe_refuse("get_workflow")
        found = self.rows.get(workflow_id)
        if found is None or workflow_id in self.hidden:
            raise ApiError("workflow.not_found", status=404)
        return found

    async def create_workflow(
        self,
        ctx: TenantContext,
        name: str,
        *,
        description: str = "",
        graph: WorkflowGraph | None = None,
        settings: WorkflowSettings | None = None,
    ) -> Workflow:
        self._maybe_refuse("create_workflow")
        workflow = Workflow(
            id=new_id("wf"),
            name=name,
            description=description,
            state="draft",
            revision=1,
            graph=graph or WorkflowGraph(),
            settings=settings or WorkflowSettings(),
            problems=[],
            created_by="usr_" + "0" * 32,
            created_at=NOW,
            updated_at=NOW,
        )
        self.rows[workflow.id] = workflow
        self.created.append(workflow.id)
        return workflow

    async def update_workflow_draft(
        self,
        ctx: TenantContext,
        workflow_id: str,
        if_match: int | None,
        change: WorkflowDraftChange,
    ) -> Workflow:
        self._maybe_refuse("update_workflow_draft")
        self.written[workflow_id] = change
        return self.rows[workflow_id]

    async def delete_workflow(self, ctx: TenantContext, workflow_id: str) -> None:
        self.log.append("delete_workflow")
        self._maybe_refuse("delete_workflow")
        self.deleted.append(workflow_id)
        self.rows.pop(workflow_id, None)

    def live(self) -> list[str]:
        return [one for one in self.created if one in self.rows]


class FakeConnections:
    """M5's ``usable_kinds``, with M5's two refusals."""

    def __init__(self, kinds: dict[str, str], usable: set[str] | None = None) -> None:
        self.kinds = kinds
        self.usable = set(kinds) if usable is None else usable
        self.asked: list[list[str]] = []

    async def usable_kinds(self, ctx: TenantContext, connection_ids: list[str]) -> dict[str, str]:
        self.asked.append(list(connection_ids))
        for connection_id in connection_ids:
            if connection_id not in self.kinds:
                raise ApiError("connection.not_found", status=404)
            if connection_id not in self.usable:
                raise ApiError("connection.use_forbidden", status=403)
        return {one: self.kinds[one] for one in connection_ids}


class FakeProviders:
    """M4's ``provider_kinds``: a provider it does not have is left out, as M4 leaves it out."""

    def __init__(self, kinds: dict[str, str]) -> None:
        self.kinds = kinds
        self.asked: list[list[str]] = []

    async def provider_kinds(
        self, ctx: TenantContext, provider_ids: Sequence[str]
    ) -> dict[str, str]:
        self.asked.append(list(provider_ids))
        return {one: self.kinds[one] for one in provider_ids if one in self.kinds}


class FakeTools:
    """M5's ``describe_tool``: the versions this install has, and M5's own two not-found codes."""

    def __init__(self, known: set[tuple[str, int]]) -> None:
        self.known = known
        self.asked: list[tuple[str, int]] = []

    async def describe_tool(self, ctx: TenantContext, ref: ToolRef) -> ToolDescriptor:
        self.asked.append((ref.tool_id, ref.schema_version))
        if not any(tool == ref.tool_id for tool, _ in self.known):
            raise ApiError("tool.not_found", status=404)
        if (ref.tool_id, ref.schema_version) not in self.known:
            raise ApiError("tool.version_not_found", status=404)
        return ToolDescriptor.model_validate(
            {
                "tool_id": ref.tool_id,
                "schema_version": ref.schema_version,
                "name": ref.tool_id,
                "description": ref.tool_id,
                "effect": "read",
                "source": "builtin",
                "input_schema": {"type": "object"},
                "output_schema": {"type": "object"},
            }
        )


class FakeAuthorizer:
    """M1's ``authorize`` over a set of actions the caller has."""

    def __init__(self, actions: set[str]) -> None:
        self.actions = actions
        self.asked: list[str] = []

    async def authorize(self, ctx: TenantContext, action: str) -> None:
        self.asked.append(action)
        if action not in self.actions:
            raise ApiError("auth.forbidden", status=403)


def context(credential: CredentialKind = "session") -> TenantContext:
    """A tenant context as ``Transfers`` reads it: the credential kind and the actor."""
    actor_kind = {"session": "user", "api_key": "api_key", "run": "run"}.get(credential, "user")
    return TenantContext(
        tenant_id="ten_" + "1" * 32,
        actor=Actor(kind=actor_kind, id="usr_" + "2" * 32),  # type: ignore[arg-type]
        credential=credential,
        credential_hash=SecretStr("not-a-real-hash"),
        source="ui",
        request_id="req-transfer",
    )
