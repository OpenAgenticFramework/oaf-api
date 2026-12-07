# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's route to a pinned MCP server, and M3's question about its secret (oaf-kernel#192).

``oaf-runner`` binds one broker route per MCP server a run pins (oaf-runner#77), named by the server
id. Two reads serve it, and both answer from the same checks, made here, on every call:

* ``route`` is ``ToolsInternalV1.mcp_server_route``: the server's registered endpoint, and where its
  connection's secret goes when R29 admits it.
* ``secret_connection`` is what M3's ``credential_for_broker_mcp`` asks before it reads the secret:
  the connection whose secret the route injects, or ``None``.

**The checks, in this order.** A ``run`` credential and nothing else. The server must be pinned by
the caller's own run: a tool ``<server id>.<name>`` among the pins of the run's version
(``RunToolPins``, never a list the caller sends). Then the row behind the tenant wall, not deleted.
Unknown, malformed, deleted, another tenant's and not pinned are one answer,
``mcp_server.not_found``, so a run cannot probe the tenant's servers.

**The injection** is set only when the server has a connection whose ``secret_hosts`` holds the
endpoint's host (R29), and only in a placement the broker can write: the connection kind's own test
request (oaf-api#473 ruling 6), with a header named by a setting resolved here. A kind whose test
request carries its secret any other way (``basic_pair``), or has none, gets no injection: the
broker then sends no secret (worker ruling). The secret itself is never here: ``secret_connection``
names the connection, and M3 reads it.

**A restricted connection** (OpenAgenticFramework#671) must be assigned to the agent or workflow the
run executes, checked after the pin and before anything is answered: ``connection.not_assigned``,
from both reads. The secret's target then carries the instance found, which M3 hands to
``record_first_use``.

**When the pins cannot be read** the reader raises ``platform.unavailable`` (503), never an empty
pin list (``run_packages``'s rule).
"""

import logging
from dataclasses import dataclass
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import ConnectionInfo, McpServerRoute, mcp_server_of_tool
from oaf_kernel.contracts.m06_agents import AgentVersionRef
from oaf_kernel.contracts.m09_orchestrator import GetRunPinsRequest
from oaf_kernel.db import bind_credential, scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m05_tools.kinds import KINDS as CATALOGUE
from oaf_api.m05_tools.kinds import KindDefinition, url_host

logger = logging.getLogger(__name__)

__all__ = [
    "McpSecretTarget",
    "McpServerRoutes",
    "OrchestratorRunTools",
    "RunToolPins",
    "RunToolVersions",
    "RunToolsUnavailable",
    "broker_placement",
]

SCHEMA = "m05_tools"
#: The encodings the broker writes (``oaf_kernel.contracts.m10_runner.InjectEncoding``).
_BROKER_ENCODINGS = frozenset({"raw", "basic_x_access_token"})


class RunToolPins(Protocol):
    """The tool ids the caller's own run's version pins."""

    async def tool_ids(self, ctx: TenantContext) -> frozenset[str]: ...


class RunToolVersions(Protocol):
    """The ``(tool id, schema version)`` pairs the caller's own run's version pins: what an
    imported operation's route is built from (``import_routes``), never a list the caller sends."""

    async def tool_pins(self, ctx: TenantContext) -> frozenset[tuple[str, int]]: ...


class RunAssignments(Protocol):
    """M5's check of a restricted connection for the run's own target (OpenAgenticFramework#671
    item 4), ``PostgresConnections.run_assignment``: its ``asg_`` instance, or
    ``connection.not_assigned``."""

    async def run_assignment(self, ctx: TenantContext, connection_id: str) -> str: ...


class FrozenReader(Protocol):
    """``AgentDefinitions.get_frozen`` in process (M6)."""

    async def get_frozen(self, ctx: TenantContext, ref: AgentVersionRef) -> Any: ...


def _own_run(ctx: TenantContext) -> str:
    if ctx.credential != "run" or ctx.actor.kind != "run":
        raise ApiError("auth.credential_kind_not_accepted", status=403)
    return ctx.actor.id


def _not_found() -> ApiError:
    return ApiError("mcp_server.not_found", status=404)


class OrchestratorRunTools:
    """The run's definition from M9's ``get_run_pins`` under the run's own credential, then the
    frozen agent's tool pins from M6. A workflow's run pins no MCP server here (worker ruling: its
    nodes' tools reach the box through their own route bindings). Every failure to read is
    ``platform.unavailable``, never "no pins"."""

    def __init__(self, client: Any, agents: FrozenReader) -> None:
        self._client = client
        self._agents = agents

    async def tool_ids(self, ctx: TenantContext) -> frozenset[str]:
        return frozenset(tool_id for tool_id, _ in await self.tool_pins(ctx))

    async def tool_pins(self, ctx: TenantContext) -> frozenset[tuple[str, int]]:
        run_id = _own_run(ctx)
        try:
            with bind_credential(ctx):
                pins = await self._client.get_run_pins(GetRunPinsRequest(run_id=run_id))
            definition = pins.definition
            if definition.kind != "agent":
                return frozenset()
            frozen = await self._agents.get_frozen(
                ctx, AgentVersionRef(agent_id=definition.id, version=definition.version)
            )
            return frozenset((tool.pin.tool_id, tool.pin.schema_version) for tool in frozen.tools)
        except Exception as exc:  # noqa: BLE001 - every failure is the same answer, by design
            cause = exc.code if isinstance(exc, ApiError) else type(exc).__name__
            logger.warning("a run's tool pins could not be read (%s); 503", cause)
            raise ApiError("platform.unavailable", status=503) from None


class RunToolsUnavailable:
    """No service token: no run's pins can be read, so ``platform.unavailable``."""

    async def tool_ids(self, ctx: TenantContext) -> frozenset[str]:
        _own_run(ctx)
        raise ApiError("platform.unavailable", status=503)

    async def tool_pins(self, ctx: TenantContext) -> frozenset[tuple[str, int]]:
        _own_run(ctx)
        raise ApiError("platform.unavailable", status=503)


@dataclass(frozen=True)
class McpSecretTarget:
    """What M3 asks before it reads a server's secret: the connection the route injects and the
    host the route sends to (the server's registered endpoint's host, which never changes under
    one server id: no application login may update ``url`` or ``connection_id``)."""

    connection: ConnectionInfo
    host: str


@dataclass(frozen=True)
class _Found:
    route: McpServerRoute
    target: McpSecretTarget | None  # set exactly when the route injects


class McpServerRoutes:
    """The two reads over ``m05_tools`` (the module docstring is the design)."""

    def __init__(
        self,
        engine: AsyncEngine,
        pins: RunToolPins,
        *,
        assignments: RunAssignments | None = None,
        kinds: dict[str, KindDefinition] | None = None,
    ) -> None:
        """``assignments`` is M5's own check of a restricted connection; unbound, a server whose
        connection is restricted answers ``platform.unavailable``, never a route."""
        self._engine = engine
        self._pins = pins
        self._assignments = assignments
        self._kinds = dict(CATALOGUE if kinds is None else kinds)

    async def route(self, ctx: TenantContext, server_id: str) -> McpServerRoute:
        return (await self._find(ctx, server_id)).route

    async def secret_connection(self, ctx: TenantContext, server_id: str) -> McpSecretTarget | None:
        """The connection whose secret the server's route injects and the host it goes to, under
        the same checks; ``None`` when the server is not the run's to reach or injects nothing."""
        try:
            return (await self._find(ctx, server_id)).target
        except ApiError as exc:
            if exc.code == "mcp_server.not_found":
                return None
            raise

    async def _find(self, ctx: TenantContext, server_id: str) -> _Found:
        _own_run(ctx)
        try:
            server_uuid = to_uuid(server_id, "mcps")
        except ApiError:
            raise _not_found() from None
        if server_id not in {mcp_server_of_tool(t) for t in await self._pins.tool_ids(ctx)}:
            raise _not_found()
        async with scoped_transaction(self._engine, ctx) as conn:
            server = (
                await conn.execute(
                    text(
                        f"SELECT url, connection_id FROM {SCHEMA}.mcp_servers "
                        "WHERE id = :id AND deleted_at IS NULL"
                    ),
                    {"id": server_uuid},
                )
            ).first()
            if server is None:
                raise _not_found()
            connection = None
            if server.connection_id is not None:
                connection = (
                    await conn.execute(
                        text(
                            "SELECT id, name, kind, status, secret_id, settings, secret_hosts, "
                            f"assignment_required FROM {SCHEMA}.connections WHERE id = :id"
                        ),
                        {"id": server.connection_id},
                    )
                ).first()
        # A restricted connection must be assigned to the run's own target before the server is
        # answered at all (OpenAgenticFramework#671 item 4): after the pin check, so a server the
        # run does not pin stays ``mcp_server.not_found`` whatever its connection.
        assignment_id: str | None = None
        if connection is not None and connection.assignment_required:
            if self._assignments is None:
                logger.error("a restricted MCP connection with no assignment check bound; 503")
                raise ApiError("platform.unavailable", status=503)
            assignment_id = await self._assignments.run_assignment(
                ctx, from_uuid(connection.id, "conn")
            )
        base = McpServerRoute(server_id=server_id, base_url=server.url)
        if connection is None or connection.secret_id is None:
            return _Found(base, None)
        host = url_host(server.url)
        if host not in tuple(connection.secret_hosts or ()):
            return _Found(base, None)  # R29: the secret never goes to a host it was not given
        placement = self._placement(connection.kind, dict(connection.settings or {}))
        if placement is None:
            return _Found(base, None)
        header, scheme, encoding, field = placement
        route = McpServerRoute(
            server_id=server_id,
            base_url=server.url,
            inject_header=header,
            inject_scheme=scheme,
            inject_encoding=encoding,  # type: ignore[arg-type]
            secret_field=field,
        )
        info = ConnectionInfo(
            connection_id=from_uuid(connection.id, "conn"),
            name=connection.name,
            kind=connection.kind,
            status=connection.status,
            secret_id=from_uuid(connection.secret_id, "sec"),
            secret_hosts=tuple(connection.secret_hosts or ()),
            assignment_id=assignment_id,
        )
        return _Found(route, McpSecretTarget(connection=info, host=host))

    def _placement(
        self, kind_name: str, settings: dict[str, Any]
    ) -> tuple[str, str | None, str, str] | None:
        return broker_placement(self._kinds.get(kind_name), settings)


def broker_placement(
    kind: KindDefinition | None, settings: dict[str, Any]
) -> tuple[str, str | None, str, str] | None:
    """Header, scheme, encoding and secret field of the kind's test request, or ``None`` when the
    broker cannot write it (oaf-api#473 ruling 6): no test request, more than one secret field, an
    encoding the broker does not write, or a header named by a setting the connection lacks."""
    if kind is None or kind.test is None or len(kind.secret_fields) != 1:
        return None
    spec = kind.test
    if spec.inject_encoding not in _BROKER_ENCODINGS:
        return None
    header = spec.inject_header
    if header.startswith("{") and header.endswith("}"):
        named = settings.get(header[1:-1])
        if not isinstance(named, str) or not named:
            return None
        header = named
    return header, spec.inject_scheme, spec.inject_encoding, kind.secret_fields[0]
