# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's route to a pinned MCP server and M3's question about its secret (oaf-kernel#192),
over the real tables: ``McpServerRoutes.route`` and ``secret_connection``, and the run-tool reader.

``M05RunnerMcpSuite`` holds the operation over the listener (``tests/contract``); these hold the
half M3 asks, which the suite does not reach, and the placement and reader rules.
"""

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m06_agents import ACTIONS as M06_ACTIONS
from oaf_kernel.contracts.m06_agents import AgentEngineSettings
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m05_tools import MCP_HOST, MCP_URL, REPOSITORY, TOKEN
from pydantic import SecretStr

from oaf_api.m05_tools.mcp_routes import McpServerRoutes, OrchestratorRunTools, RunToolsUnavailable
from oaf_api.m06_agents.service import PostgresAgents
from oaf_api.m06_agents.types import (
    AgentDraftChange,
    AgentModelChoice,
    AgentToolChoice,
    EngineChoice,
)
from oaf_api.m13_observability.audit import PostgresAuditLog
from tests.dbsupport import Install
from tests.m05.runner_harness import RealRunnerMcpHarness
from tests.m06.harness import (
    MINIMAL_GIT,
    STUB_PROVIDER,
    STUB_TOOLS_MODEL,
    StubEngines,
    StubModels,
    StubPins,
)

GITHUB_HOSTS = ["api.github.com", "github.com"]


@pytest.fixture
async def h(install: Install, fresh_db: str, tmp_path: Path) -> AsyncIterator[RealRunnerMcpHarness]:
    built = RealRunnerMcpHarness(install, fresh_db, tmp_path / "master-keys", tmp_path / "files")
    await built.start()
    try:
        yield built
    finally:
        await built.close()


async def _server_with_connection(h: RealRunnerMcpHarness) -> tuple[TenantContext, str, str]:
    creator = await h.context("t1", "session", "builder")
    connection_id = await h.create_github_connection(creator, REPOSITORY, TOKEN)
    await h.update_connection(creator, connection_id, secret_hosts=[*GITHUB_HOSTS, MCP_HOST])
    await h.serve_mcp(MCP_URL, [{"name": "lookup", "inputSchema": {"type": "object"}}])
    outcome = await h.register_mcp(creator, MCP_URL, connection_id=connection_id)
    assert outcome.id is not None, outcome
    return creator, connection_id, outcome.id


async def test_m3s_question_follows_the_current_state(h: RealRunnerMcpHarness) -> None:
    """``secret_connection`` names the server's connection for a run that pins it, and ``None``
    once the host leaves ``secret_hosts``, once the server is deleted, and for a run that does
    not pin it -- each read against the state at the time, never a stored answer."""
    creator, connection_id, server = await _server_with_connection(h)
    run = await h.run_context("t1", [f"{server}.lookup"])
    other = await h.run_context("t1", ["web.fetch"])
    found = await h.mcp_routes.secret_connection(run, server)
    assert found is not None and found.connection.connection_id == connection_id
    assert found.host == MCP_HOST
    assert await h.mcp_routes.secret_connection(other, server) is None
    route = await h.mcp_routes.route(run, server)
    # github_token's test request: Authorization: Bearer <token>, the one secret field.
    assert (
        route.inject_header,
        route.inject_scheme,
        route.inject_encoding,
        route.secret_field,
    ) == (
        "Authorization",
        "Bearer",
        "raw",
        "token",
    )
    assert TOKEN not in route.model_dump_json()

    await h.update_connection(creator, connection_id, secret_hosts=GITHUB_HOSTS)
    assert await h.mcp_routes.secret_connection(run, server) is None
    bare = await h.mcp_routes.route(run, server)
    assert (bare.base_url, bare.inject_header, bare.inject_encoding) == (MCP_URL, None, None)

    await h.update_connection(creator, connection_id, secret_hosts=[*GITHUB_HOSTS, MCP_HOST])
    assert await h.mcp_routes.secret_connection(run, server) is not None
    await h.mcp.delete(creator, server)
    assert await h.mcp_routes.secret_connection(run, server) is None
    with pytest.raises(ApiError) as gone:
        await h.mcp_routes.route(run, server)
    assert gone.value.code == "mcp_server.not_found"


async def test_pins_of_another_tenants_run_with_the_same_id_are_not_these(
    h: RealRunnerMcpHarness,
) -> None:
    _creator, _connection_id, server = await _server_with_connection(h)
    run = await h.run_context("t1", [])
    t2 = (await h.context("t2", "session", "builder")).tenant_id
    stranger = run.model_copy(update={"tenant_id": t2})
    h.run_tools.runs[(stranger.tenant_id, stranger.actor.id)] = frozenset({f"{server}.lookup"})
    assert await h.mcp_routes.secret_connection(run, server) is None
    with pytest.raises(ApiError) as refused:
        await h.mcp_routes.route(run, server)
    assert refused.value.code == "mcp_server.not_found"


def _run(kind: str = "run") -> TenantContext:
    return TenantContext(
        tenant_id="ten_" + "1" * 32,
        actor=Actor(kind="run" if kind == "run" else "user", id="run_" + "a" * 32),
        credential=kind,  # type: ignore[arg-type]
        credential_hash=SecretStr("0" * 64),
        source="system",
        request_id="req_1",
    )


class _Pins:
    def __init__(self, definition: DefinitionRef | None, fail: Exception | None = None) -> None:
        self.definition = definition
        self.fail = fail

    async def get_run_pins(self, request: Any) -> Any:
        if self.fail is not None:
            raise self.fail

        class Answer:
            definition = self.definition

        return Answer()


class _Agents:
    def __init__(self, tool_ids: list[str]) -> None:
        self.tool_ids = tool_ids
        self.asked: list[Any] = []

    async def get_frozen(self, ctx: TenantContext, ref: Any) -> Any:
        self.asked.append(ref)

        class Pin:
            def __init__(self, tool_id: str) -> None:
                self.tool_id = tool_id
                self.schema_version = 1

        class Tool:
            def __init__(self, tool_id: str) -> None:
                self.pin = Pin(tool_id)

        class Frozen:
            tools = [Tool(t) for t in self.tool_ids]

        return Frozen()


async def test_the_run_tools_are_its_frozen_agents_pins_and_a_failure_is_never_none() -> None:
    server = "mcps_" + "b" * 32
    agents = _Agents([f"{server}.lookup", "web.fetch"])
    agent = DefinitionRef(kind="agent", id="agt_" + "c" * 32, version=3)
    reader = OrchestratorRunTools(_Pins(agent), agents)
    assert await reader.tool_ids(_run()) == {f"{server}.lookup", "web.fetch"}
    assert [(r.agent_id, r.version) for r in agents.asked] == [(agent.id, 3)]
    workflow = DefinitionRef(kind="workflow", id="wfl_" + "c" * 32, version=1)
    assert await OrchestratorRunTools(_Pins(workflow), agents).tool_ids(_run()) == frozenset()
    for failing in (
        OrchestratorRunTools(_Pins(None, ApiError("run.not_found", status=404)), agents),
        OrchestratorRunTools(_Pins(None, TimeoutError()), agents),
        RunToolsUnavailable(),
    ):
        with pytest.raises(ApiError) as down:
            await failing.tool_ids(_run())
        assert down.value.code == "platform.unavailable"
    with pytest.raises(ApiError) as kind:
        await reader.tool_ids(_run("session"))
    assert kind.value.code == "auth.credential_kind_not_accepted"


# ---------------------------------------------------------------- the production reader, end to end


class _RunPinsOf:
    """``M09.get_run_pins`` for one run: the definition it names, as oaf-orchestrator answers."""

    def __init__(self, definition: DefinitionRef) -> None:
        self.definition = definition

    async def get_run_pins(self, request: Any) -> Any:
        class Answer:
            definition = self.definition

        return Answer()


def _plant_running(
    h: RealRunnerMcpHarness, run: TenantContext, agent_id: str, version: int
) -> None:
    """The scope M9 records at start for a run of ``agent_id`` version ``version`` (its
    ``version_ref`` and no children), the shape oaf-orchestrator's ``start_run`` writes."""
    h.su.execute(
        "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
        "child_refs) VALUES (%s, %s, %s, 'usr_planted', %s)",
        (
            to_uuid(run.tenant_id, "ten"),
            to_uuid(run.actor.id, "run"),
            f"agent:{agent_id}:{version}",
            [],
        ),
    )


async def _published_agent(
    h: RealRunnerMcpHarness, agents: PostgresAgents, tools: list[str], connection_id: str
) -> str:
    """An agent on ``minimal@0.2.0`` pinning ``tools``. A tool that acts through a connection
    needs the ``git`` setting to bind one of its kind (M6's publish), so it binds the server's."""
    owner = await h.context("t1", "session", "owner")
    agent = await agents.create_agent(owner, "MCP agent", None)
    agent = await agents.update_agent_draft(
        owner,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="Look it up.",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL),
            engine=EngineChoice(engine_id=MINIMAL_GIT.engine_id, version=MINIMAL_GIT.version),
            engine_settings=AgentEngineSettings(
                git={"connection_id": connection_id, "base_ref": "main"}
            ),
            tools=[AgentToolChoice(tool_id=t, approval_off=t.startswith("mcps_")) for t in tools],
        ),
    )
    published = await agents.publish_agent(owner, agent.id, agent.revision)
    assert published.version == 1
    return agent.id


async def test_the_production_reader_reads_the_frozen_agent_under_the_run_credential(
    h: RealRunnerMcpHarness,
) -> None:
    """The path ``create_internal_app`` builds: ``OrchestratorRunTools`` over the real M6 and M1,
    under the run's own credential. M1 admits ``agent.read`` for the agent the run's recorded
    scope names, so the route and M3's question both answer for the server its version pins.

    The refused direction is held too, or a reader that admitted every run could not be told
    from this one: a run whose scope names another agent, and one with no scope at all, read no
    pins, and that is ``platform.unavailable``, never an empty list."""
    _creator, connection_id, server = await _server_with_connection(h)
    h.m01.registry.declare(M06_ACTIONS)
    models = StubModels()
    agents = PostgresAgents(
        h.engine,
        PostgresAuditLog(h.engine, h.m01.authorizer),
        h.m01.authorizer,
        models,
        StubEngines((MINIMAL_GIT,)),
        tools=h.catalogue,
        connections=h.connections,
        pins=StubPins(models),
        scopes=h.m01.credentials,
    )
    agent_id = await _published_agent(h, agents, [f"{server}.lookup"], connection_id)
    other_id = await _published_agent(h, agents, ["files.read"], connection_id)
    definition = DefinitionRef(kind="agent", id=agent_id, version=1)
    reader = OrchestratorRunTools(_RunPinsOf(definition), agents)
    routes = McpServerRoutes(h.engine, reader)

    run = await h.context("t1", "run")
    _plant_running(h, run, agent_id, 1)
    assert await reader.tool_ids(run) == {f"{server}.lookup"}
    route = await routes.route(run, server)
    assert (route.base_url, route.inject_header) == (MCP_URL, "Authorization")
    found = await routes.secret_connection(run, server)
    assert found is not None and found.connection.connection_id == connection_id
    assert found.host == MCP_HOST

    stranger = await h.context("t1", "run")
    _plant_running(h, stranger, other_id, 1)
    unscoped = await h.context("t1", "run")
    for refused in (stranger, unscoped):
        for call in (routes.route(refused, server), routes.secret_connection(refused, server)):
            with pytest.raises(ApiError) as down:
                await call
            assert down.value.code == "platform.unavailable"
