# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Export definitions to a file and import them back as drafts (oaf-api#98).

It owns no table. Every read and every write goes through M6's and M8's own public calls under the
caller's own credential, so permissions, edit locks, audit and events are the caller's. The
creating is ``oaf_api.new_drafts``, shared with the starters: every draft of the file is created,
then each is filled in, and when a later part fails what was already created is deleted again.

**Export takes what the chosen definitions depend on.** A workflow's agents, an agent's child
agents, a sub-workflow and the error workflow are followed until nothing new is met, bounded by
``MAX_ITEMS``. An id the caller **asked for** and cannot read is the caller's error and refused as
M6 or M8 refused it; a **dependency** that cannot be read is left out and said so in the item's
``left_out``, because an export that fails on one unreadable child would be an export nobody can
make.

**A connection's kind is read best-effort.** ``usable_kinds`` asks M5 ``connection.use``, which
the person exporting may not have for every connection an agent binds. One refused connection
leaves its blank with no kind rather than refusing the export: the blank still has to be filled,
and the kind is a hint for the screen, not a thing the file needs.

**Import is two steps and the second re-checks everything the first did.** The preview is advisory
-- the install can change between the two calls, and nothing stops a caller going straight to the
import -- so every refusal the preview reports, ``import_definitions`` makes again for itself.
"""

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Protocol

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m05_tools import ToolDescriptor, ToolRef
from oaf_kernel.errors import ApiError
from oaf_kernel.workflows.node_kinds import NodeKindCatalogue

from oaf_api.m06_agents.service import EDIT as AGENT_EDIT
from oaf_api.m06_agents.types import Agent
from oaf_api.m08_workflows.service import EDIT as WORKFLOW_EDIT
from oaf_api.m08_workflows.types import Workflow
from oaf_api.new_drafts import Agents as AgentWrites
from oaf_api.new_drafts import Workflows as WorkflowWrites
from oaf_api.new_drafts import create_drafts
from oaf_api.transfer import pack, unpack
from oaf_api.transfer.refs import found_in
from oaf_api.transfer.types import (
    MAX_ITEMS,
    DefinitionBundle,
    DefinitionImportPreview,
    ImportedAgent,
    ImportedDefinitions,
    ImportedModelChoice,
    ImportedWorkflow,
)

__all__ = ["Transfers"]

#: Who may export or import: a person or a key of theirs. Never a run -- a definition file is a
#: person moving their own work between installs, and nothing of a run's reaches for one.
_KINDS: frozenset[CredentialKind] = frozenset({"session", "api_key"})
#: The refusals a dependency read is allowed to answer before it is left out rather than raised.
_UNREADABLE = frozenset({400, 403, 404})
#: M05's two codes for a tool, or a version of it, this install does not have.
_NO_TOOL = frozenset({"tool.not_found", "tool.version_not_found"})


class Agents(AgentWrites, Protocol):
    async def get_agent(self, ctx: TenantContext, agent_id: str) -> Agent: ...


class Workflows(WorkflowWrites, Protocol):
    async def get_workflow(self, ctx: TenantContext, workflow_id: str) -> Workflow: ...


class Connections(Protocol):
    async def usable_kinds(
        self, ctx: TenantContext, connection_ids: list[str]
    ) -> dict[str, str]: ...


class Providers(Protocol):
    async def provider_kinds(
        self, ctx: TenantContext, provider_ids: Sequence[str]
    ) -> dict[str, str]: ...


class Tools(Protocol):
    async def describe_tool(self, ctx: TenantContext, ref: ToolRef) -> ToolDescriptor: ...


class Authorizer(Protocol):
    async def authorize(self, ctx: TenantContext, action: str) -> None: ...


def _refused(field: str, reason: str, **rest: object) -> ApiError:
    return ApiError(
        "request.validation", status=422, details={"field": field, "reason": reason, **rest}
    )


class Transfers:
    def __init__(
        self,
        agents: Agents,
        workflows: Workflows,
        connections: Connections,
        providers: Providers,
        tools: Tools,
        authorizer: Authorizer,
        catalogue: NodeKindCatalogue,
    ) -> None:
        self._agents = agents
        self._workflows = workflows
        self._connections = connections
        self._providers = providers
        self._tools = tools
        self._authorizer = authorizer
        self._catalogue = catalogue

    @staticmethod
    def _admit(ctx: TenantContext) -> None:
        if ctx.credential not in _KINDS:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    @staticmethod
    def now() -> datetime:
        return datetime.now(UTC)

    # --- export ---------------------------------------------------------------------------

    async def export_definitions(
        self, ctx: TenantContext, agent_ids: Sequence[str], workflow_ids: Sequence[str]
    ) -> DefinitionBundle:
        """One file holding the current draft of each of these, and of what they depend on."""
        self._admit(ctx)
        if not agent_ids and not workflow_ids:
            raise _refused("agent_ids", "required")
        agents, workflows = await self._closure(ctx, agent_ids, workflow_ids)
        connections, models = pack.used(agents, workflows)
        return pack.pack(
            agents,
            workflows,
            connection_kinds=await self._connection_kinds(ctx, connections),
            provider_kinds=await self._providers.provider_kinds(
                ctx, [provider for provider, _ in models]
            ),
            exported_at=self.now(),
        )

    async def _closure(
        self, ctx: TenantContext, agent_ids: Sequence[str], workflow_ids: Sequence[str]
    ) -> tuple[list[Agent], list[Workflow]]:
        """The chosen definitions and everything they point at, breadth first from what was asked
        for, so one request always answers in the same order."""
        agents: dict[str, Agent] = {}
        workflows: dict[str, Workflow] = {}
        todo: list[tuple[bool, str, bool]] = [
            *((True, one, True) for one in dict.fromkeys(agent_ids)),
            *((False, one, True) for one in dict.fromkeys(workflow_ids)),
        ]
        while todo:
            is_agent, item_id, asked = todo.pop(0)
            if item_id in (agents if is_agent else workflows):
                continue
            if len(agents) + len(workflows) >= MAX_ITEMS:
                raise _refused("bundle", "too_many_items", limit=MAX_ITEMS)
            if is_agent:
                agent = await self._read_agent(ctx, item_id, asked)
                if agent is None:
                    continue
                agents[item_id] = agent
                todo.extend((True, child, False) for child in agent.child_agents)
                continue
            workflow = await self._read_workflow(ctx, item_id, asked)
            if workflow is None:
                continue
            workflows[item_id] = workflow
            found = found_in(workflow.graph.model_dump(mode="json"))
            found_in(workflow.settings.model_dump(mode="json"), found)
            todo.extend((True, one, False) for one in found.agents)
            todo.extend((False, one, False) for one in found.workflows)
        return list(agents.values()), list(workflows.values())

    async def _read_agent(self, ctx: TenantContext, agent_id: str, asked: bool) -> Agent | None:
        """The agent, or ``None`` for a **dependency** M6 would not answer for (docstring)."""
        try:
            return await self._agents.get_agent(ctx, agent_id)
        except ApiError as exc:
            if asked or exc.status not in _UNREADABLE:
                raise
            return None

    async def _read_workflow(
        self, ctx: TenantContext, workflow_id: str, asked: bool
    ) -> Workflow | None:
        """The workflow, or ``None`` for a dependency M8 would not answer for."""
        try:
            return await self._workflows.get_workflow(ctx, workflow_id)
        except ApiError as exc:
            if asked or exc.status not in _UNREADABLE:
                raise
            return None

    async def _connection_kinds(
        self, ctx: TenantContext, connection_ids: Sequence[str]
    ) -> dict[str, str]:
        """Each connection's kind where the caller may use it; see the module docstring. Asked one
        at a time, because M5 refuses a whole list when one entry is refused."""
        kinds: dict[str, str] = {}
        for connection_id in connection_ids:
            try:
                kinds.update(await self._connections.usable_kinds(ctx, [connection_id]))
            except ApiError:
                continue
        return kinds

    # --- import ---------------------------------------------------------------------------

    async def preview_import(
        self, ctx: TenantContext, bundle: DefinitionBundle
    ) -> DefinitionImportPreview:
        """What the file would make, the blanks to fill, and what this install does not have.
        Nothing is written and nothing is reserved."""
        self._admit(ctx)
        unpack.check(bundle)
        await self._may_create(ctx, bundle)
        return DefinitionImportPreview(
            format_version=bundle.format_version,
            agents=[agent.name for agent in bundle.agents],
            workflows=[workflow.name for workflow in bundle.workflows],
            connections=list(bundle.connections),
            models=list(bundle.models),
            missing=unpack.missing(
                bundle, tools=await self._tools_here(ctx, bundle), catalogue=self._catalogue
            ),
            may_hold_secrets=unpack.notes(bundle),
        )

    async def import_definitions(
        self,
        ctx: TenantContext,
        bundle: DefinitionBundle,
        connections: Mapping[str, str],
        models: Mapping[str, ImportedModelChoice],
    ) -> ImportedDefinitions:
        """Create a draft for everything the file holds, or create none.

        Nothing is published and nothing that already exists is touched: every call is a create,
        or a draft write of something this call just created.
        """
        self._admit(ctx)
        unpack.check(bundle)
        await self._may_create(ctx, bundle)
        unpack.check_choices(bundle, connections, models)
        lacking = unpack.missing(
            bundle, tools=await self._tools_here(ctx, bundle), catalogue=self._catalogue
        )
        if lacking:
            # M05's and M08's own codes for the two cases, so a client that already knows them
            # needs nothing new; ``details.missing`` is every one, not the first.
            first = next((one for one in lacking if one.kind == "tool"), lacking[0])
            tool = first.kind == "tool"
            raise ApiError(
                "tool.version_not_found" if tool else "workflow.node_kind_not_found",
                status=404 if tool else 400,
                details={"missing": [one.model_dump(mode="json") for one in lacking]},
            )
        await self._choices_fit(ctx, bundle, connections, models)
        new_agents, new_workflows = unpack.plan(bundle, connections, models)
        made = await create_drafts(self._agents, self._workflows, ctx, new_agents, new_workflows)
        return ImportedDefinitions(
            agents=[ImportedAgent(name=name, agent_id=made.agents[name]) for name in made.agents],
            workflows=[
                ImportedWorkflow(name=name, workflow_id=made.workflows[name])
                for name in made.workflows
            ],
        )

    async def _may_create(self, ctx: TenantContext, bundle: DefinitionBundle) -> None:
        """Refuse a caller who may not create what the file holds, before anything is made.

        M6's and M8's own creates check this too, so this is not what makes the import safe -- it
        is what makes the refusal arrive before half a file has been created and deleted again.
        Only for the kinds the file actually holds: a file of agents alone asks nothing of
        ``workflow.edit``.
        """
        if bundle.agents:
            await self._authorizer.authorize(ctx, AGENT_EDIT)
        if bundle.workflows:
            await self._authorizer.authorize(ctx, WORKFLOW_EDIT)

    async def _tools_here(
        self, ctx: TenantContext, bundle: DefinitionBundle
    ) -> dict[tuple[str, int], bool]:
        """Whether this install has each tool version the file names. M05's two not-found codes
        are an answer; anything else is a fault and raised."""
        here: dict[tuple[str, int], bool] = {}
        for tool_id, version in unpack.tools_wanted(bundle):
            try:
                await self._tools.describe_tool(
                    ctx, ToolRef(tool_id=tool_id, schema_version=version)
                )
            except ApiError as exc:
                if exc.code not in _NO_TOOL:
                    raise
                here[tool_id, version] = False
                continue
            here[tool_id, version] = True
        return here

    async def _choices_fit(
        self,
        ctx: TenantContext,
        bundle: DefinitionBundle,
        connections: Mapping[str, str],
        models: Mapping[str, ImportedModelChoice],
    ) -> None:
        """Every choice is this workspace's, and a connection is one the caller may use and of
        the kind the blank asked for.

        **M5 makes the connection refusals** -- not found, and ``connection.use`` -- because a
        connection is a thing M1 shares one at a time. **M4 only says whether the provider is
        there**, because a provider is not shared one at a time: M4 has no per-provider
        permission, and a draft naming any provider of the workspace is exactly what
        ``updateAgentDraft`` already allows and what M6 already checks on the write
        (``_known_model``). This asks anyway, for the model a graph's ``agent.quick`` node carries,
        which no draft write checks until publish.

        The kind is compared for a connection and not for a provider; ``ImportDefinitionsRequest``
        says why.
        """
        picked = list(dict.fromkeys(connections.values()))
        kinds = await self._connections.usable_kinds(ctx, picked) if picked else {}
        for blank in bundle.connections:
            got = kinds.get(connections[blank.name])
            if blank.kind is not None and got != blank.kind:
                raise _refused(
                    "connections", "connection_kind", name=blank.name, expected=blank.kind
                )
        wanted = [choice.provider_id for choice in models.values()]
        known = await self._providers.provider_kinds(ctx, wanted) if wanted else {}
        for name, choice in models.items():
            if choice.provider_id not in known:
                raise ApiError(
                    "provider.not_found", status=404, details={"field": "models", "name": name}
                )
