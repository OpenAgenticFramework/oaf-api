# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M05AssignmentsHarness`` and ``M05AssignmentReadsHarness`` (OpenAgenticFramework#671, slice 1b),
and ``M03AssignmentsHarness`` over the same parts.

What is real: M5 (``PostgresConnections`` over ``m05_tools`` with this release's migration, the MCP
reads ``McpServerRoutes`` with M5's own assignment check), M1 (``authorize``, the run credentials
its resolver admits, ``run_scope`` read by M5 from the scope M9 records), M3 (the real vault, which
reads the secret and asks M5 again), M13 (the audit log) and the internal listener the broker and
the orchestrator call (``get_connection``, ``route_specs`` and ``mcp_server_route`` under a run
credential go over it, as service ``runner``).

What is planted, and why:

* **Restricted rows and assignments.** Release 1 has no operation that writes either (item 9), so
  the cluster administrator writes them: ``assignment_required = true`` on a connection made through
  the real ``createConnection``, behind release 1's ``CHECK (NOT assignment_required)``, which is
  dropped **in this test's own database only** and only when the first restricted row is planted.
  ``database_admits_a_restricted_row`` refuses to answer once it has been dropped.
* **A run's scope** as M9 records it at the run's start (``M01.record_run_scope``), and the tool ids
  its version pins (M9's ``get_run_pins`` and M6's frozen agent in production): both another
  repository's or module's answers, as in ``RealRunnerMcpHarness``.
* **The target read** of ``listTargetConnections``: M6's and M8's reads under the caller's
  credential in production (``oaf_api.assignment_targets``); here who may read a target and what its
  draft names are planted (``PlantedTargets``), exactly as the suite states them. Who may read a
  target in ``listConnectionAssignments`` is M1's ``filter_authorized``, real, over the resource and
  shares the harness writes into M1.
"""

from collections.abc import Awaitable, Callable, Iterable, Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any, Literal

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import RunScope, TargetRef
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m05_tools import (
    AssignmentTarget,
    ConnectionInfo,
    GetConnection,
    McpServerRoute,
    McpServerRouteRequest,
    RouteSpec,
    RouteSpecsRequest,
)
from oaf_kernel.contracts.m06_agents import ACTIONS as M06_ACTIONS
from oaf_kernel.contracts.m08_workflows import ACTIONS as M08_ACTIONS
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m03_vault import PLANT
from pydantic import SecretStr, ValidationError

from oaf_api.m01_identity.credentials import PostgresCredentials
from oaf_api.m05_tools.routes import tools_router
from oaf_api.m05_tools.types import (
    ConnectionSecret,
    CreateConnectionRequest,
    NewConnectionLimit,
    NewConnectionSettings,
    UpdateConnectionRequest,
)
from tests.dbsupport import Install
from tests.m05.runner_harness import RealRunnerMcpHarness

__all__ = [
    "PLANTED_KEY",
    "PlantedTargets",
    "RealAssignmentWritesHarness",
    "RealAssignmentsHarness",
    "RealM03AssignmentsHarness",
]

#: The planted secret value of every connection here; never an assertion's subject except to say
#: it was released.
PLANTED_KEY = "planted-assignment-key-0123456789"
#: Release 1's check, by its name in ``0023_connection_assignments``.
RELEASE_1_CHECK = "connections_no_assignment_required_in_release_1"
_TARGET_ACTIONS = tuple(
    a
    for a in (*M06_ACTIONS, *M08_ACTIONS)
    if a.name in ("agent.read", "agent.edit", "workflow.read", "workflow.edit")
)
Hook = Callable[[], Awaitable[None]]


class PlantedTargets:
    """``TargetConnections`` as M6 and M8 answer it, planted: (tenant id, kind, id) -> who may read
    it, and what its draft names."""

    def __init__(self) -> None:
        self.readers: dict[tuple[str, str, str], set[str]] = {}
        self.editors: dict[tuple[str, str, str], set[str]] = {}
        self.named: dict[tuple[str, str, str], set[str]] = {}

    async def named_connections(
        self, ctx: TenantContext, target: AssignmentTarget
    ) -> frozenset[str]:
        key = (ctx.tenant_id, target.target_kind, target.target_id)
        if ctx.actor.id not in self.readers.get(key, set()):
            raise ApiError("connection.assign_target_not_found", status=404)
        return frozenset(self.named.get(key, set()))

    async def check_assignable(self, ctx: TenantContext, target: AssignmentTarget) -> None:
        """Release 2 (item 7): read as M6 or M8 reads it for the caller, then edit, as
        ``AgentWorkflowTargets.check_assignable`` asks M1 (``tests/test_assignment_targets.py``
        holds that half)."""
        key = (ctx.tenant_id, target.target_kind, target.target_id)
        if ctx.actor.id not in self.readers.get(key, set()):
            raise ApiError("connection.assign_target_not_found", status=404)
        if ctx.actor.id not in self.editors.get(key, set()):
            raise ApiError("connection.assign_forbidden", status=403)


class _Api:
    """``Connections`` through the doors each caller uses: a run's three reads over the internal
    listener as service ``runner``; ``check_usable`` (M6, M8) and ``record_first_use`` (M3) and a
    person's read in process, as their callers make them."""

    def __init__(self, harness: "RealAssignmentsHarness") -> None:
        self._h = harness

    async def get_connection(self, ctx: TenantContext, connection_id: str) -> ConnectionInfo:
        if ctx.credential != "run":
            return await self._h.service.get_connection(ctx, connection_id)
        with bind_credential(ctx):
            return await self._h.tools().get_connection(GetConnection(connection_id=connection_id))

    async def route_specs(self, ctx: TenantContext, connection_ids: list[str]) -> list[RouteSpec]:
        with bind_credential(ctx):
            answer = await self._h.tools().route_specs(
                RouteSpecsRequest(connection_ids=list(connection_ids))
            )
        return list(answer.routes)

    async def mcp_server_route(self, ctx: TenantContext, server_id: str) -> McpServerRoute:
        with bind_credential(ctx):
            return await self._h.tools().mcp_server_route(
                McpServerRouteRequest(server_id=server_id)
            )

    async def check_usable(
        self, ctx: TenantContext, connection_ids: list[str], target: AssignmentTarget | None
    ) -> None:
        await self._h.service.check_usable(ctx, connection_ids, target)

    async def record_first_use(
        self, ctx: TenantContext, connection_id: str, assignment_id: str
    ) -> None:
        await self._h.service.record_first_use(ctx, connection_id, assignment_id)


class RealAssignmentsHarness(RealRunnerMcpHarness):
    #: What every connection's secret holds.
    secret_value = PLANTED_KEY

    def __init__(self, install: Install, database: str, key_dir: Path, files_dir: Path) -> None:
        super().__init__(install, database, key_dir, files_dir)
        self.targets = PlantedTargets()
        self._check_dropped = False
        self._made = 0
        self._fail_reads = 0
        self._bases: dict[str, str] = {}

    async def start(self) -> None:
        await super().start()
        self.m01.registry.declare(_TARGET_ACTIONS)
        # The service is ``service`` from here; ``connections`` is the suite's ``Connections``.
        self.service: Any = self.connections
        self.service.use_targets(self.targets)
        real = self.service._read_assignments

        async def reads(*args: Any, **kwargs: Any) -> Any:
            if self._fail_reads:
                self._fail_reads -= 1
                raise ConnectionResetError("planted: the database went away")
            return await real(*args, **kwargs)

        self.service._read_assignments = reads
        self.connections = _Api(self)  # type: ignore[assignment]

    # --- M05AssignmentsHarness -----------------------------------------------------------------

    async def create_connection(
        self, ctx: TenantContext, kind: str, *, name: str, restricted: bool
    ) -> str:
        self._made += 1
        base = f"https://api-{self._made}.assign.example"
        secret = (
            ConnectionSecret(api_key=SecretStr(self.secret_value))
            if kind == "http_api_key"
            else ConnectionSecret(token=SecretStr(self.secret_value))
        )
        created = await self.service.create(
            ctx,
            CreateConnectionRequest(
                name=name, kind=kind, secret=secret, settings=NewConnectionSettings(base_url=base)
            ),
        )
        await self.service.update(
            ctx,
            created.id,
            UpdateConnectionRequest(
                limits=[NewConnectionLimit(method="GET", path="/v1/lookup", query_keys=[])]
            ),
        )
        self._bases[created.id] = base
        self.plant_restricted(created.id, restricted)
        return created.id

    def _release_1_check_present(self) -> bool:
        return (
            self.su.execute(
                "SELECT 1 FROM pg_constraint WHERE conname = %s", (RELEASE_1_CHECK,)
            ).fetchone()
            is not None
        )

    def plant_restricted(self, connection_id: str, restricted: bool = True) -> None:
        """Set the row as the suite states it. Release 2 creates the two key kinds restricted, so
        ``restricted=False`` plants a row of an earlier release (unrestricted, whatever its kind);
        release 1's check is dropped in this test's database only if this release still has it."""
        if restricted and not self._check_dropped and self._release_1_check_present():
            self.su.execute(f"ALTER TABLE m05_tools.connections DROP CONSTRAINT {RELEASE_1_CHECK}")
            self._check_dropped = True
        self.su.execute(
            "UPDATE m05_tools.connections SET assignment_required = %s WHERE id = %s",
            (restricted, to_uuid(connection_id, "conn")),
        )

    async def run_of(
        self,
        tenant: str,
        version_ref: str,
        connection_ids: Sequence[str] = (),
        *,
        tool_ids: Sequence[str] = (),
        agent_id: str | None = None,
        child_refs: Iterable[str] = (),
    ) -> TenantContext:
        run = await self.context(tenant, "run")
        self.su.execute(
            "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
            "bound_connection_ids, child_refs, agent_id) "
            "VALUES (%s, %s, %s, 'usr_planted', %s, %s, %s)",
            (
                to_uuid(run.tenant_id, "ten"),
                to_uuid(run.actor.id, "run"),
                version_ref,
                list(connection_ids),
                list(child_refs),
                agent_id,
            ),
        )
        self.run_tools.runs[(run.tenant_id, run.actor.id)] = frozenset(tool_ids)
        return run

    async def assign(self, tenant: str, connection_id: str, target: AssignmentTarget) -> str:
        row = self.su.execute(
            "INSERT INTO m05_tools.connection_assignments (tenant_id, connection_id, target_kind, "
            "target_id, assigned_by) VALUES (%s, %s, %s, %s, 'usr_planted') "
            "ON CONFLICT (tenant_id, connection_id, target_kind, target_id) "
            "DO UPDATE SET target_id = EXCLUDED.target_id RETURNING id",
            (
                to_uuid(self.m01.tenant(tenant), "ten"),
                to_uuid(connection_id, "conn"),
                target.target_kind,
                target.target_id,
            ),
        ).fetchone()
        assert row is not None
        return from_uuid(row[0], "asg")

    async def unassign(self, tenant: str, connection_id: str, target: AssignmentTarget) -> None:
        self.su.execute(
            "DELETE FROM m05_tools.connection_assignments WHERE tenant_id = %s "
            "AND connection_id = %s AND target_kind = %s AND target_id = %s",
            (
                to_uuid(self.m01.tenant(tenant), "ten"),
                to_uuid(connection_id, "conn"),
                target.target_kind,
                target.target_id,
            ),
        )

    async def fail_next_assignment_read(self) -> None:
        self._fail_reads += 1

    async def first_use(
        self, tenant: str, connection_id: str, target: AssignmentTarget
    ) -> tuple[str, str | None]:
        row = self.su.execute(
            "SELECT id, first_used_run FROM m05_tools.connection_assignments WHERE tenant_id = %s "
            "AND connection_id = %s AND target_kind = %s AND target_id = %s",
            (
                to_uuid(self.m01.tenant(tenant), "ten"),
                to_uuid(connection_id, "conn"),
                target.target_kind,
                target.target_id,
            ),
        ).fetchone()
        assert row is not None, (connection_id, target)
        return from_uuid(row[0], "asg"), row[1]

    async def register_server(self, ctx: TenantContext, connection_id: str) -> str:
        url = f"{self._bases[connection_id]}/mcp"
        await self.serve_mcp(url, [{"name": "lookup", "inputSchema": {"type": "object"}}])
        outcome = await self.register_mcp(ctx, url, connection_id=connection_id)
        assert outcome.id is not None, outcome
        return outcome.id

    async def mcp_secret_connection(self, run: TenantContext, server_id: str) -> str | None:
        found = await self.mcp_routes.secret_connection(run, server_id)
        return None if found is None else found.connection.connection_id

    async def audit(self, tenant: str | None) -> list[AuditEntry]:
        return await super().audit(tenant)

    def database_admits_a_restricted_row(self) -> bool:
        """Asked of the schema as this release ships it: a restricted row is tried in a
        transaction that is rolled back. Refused once this test dropped the check."""
        assert not self._check_dropped, "this test dropped release 1's check"
        try:
            with self.su.transaction():
                self.su.execute(
                    "INSERT INTO m05_tools.connections (tenant_id, name, kind, created_by, "
                    "assignment_required) VALUES (gen_random_uuid(), 'probe', 'http_bearer', "
                    "'usr_probe', true)"
                )
                raise _Admitted
        except _Admitted:
            return True
        except Exception as exc:  # noqa: BLE001 - the check's refusal is the answer
            if RELEASE_1_CHECK in str(exc):
                return False
            raise

    def assignment_writes_registered(self) -> bool:
        """Whether the process's routes serve ``assignConnection`` or ``unassignConnection``."""
        router = tools_router(self.service, self.catalogue)
        served = {getattr(route, "operation_id", None) for route in router.routes}
        return bool(served & {"assignConnection", "unassignConnection"})

    # --- M05AssignmentReadsHarness -------------------------------------------------------------

    async def list_connection_assignments(
        self, ctx: TenantContext, connection_id: str
    ) -> list[tuple[str, str, str]]:
        rows: list[tuple[str, str, str]] = []
        cursor: str | None = None
        while True:
            page = await self.service.list_connection_assignments(
                ctx, connection_id, PageParams(limit=2, cursor=cursor)
            )
            rows += [(a.target_kind, a.target_id, a.assigned_by) for a in page.items]
            cursor = page.next_cursor
            if cursor is None:
                return rows

    async def list_target_connections(
        self, ctx: TenantContext, target: AssignmentTarget
    ) -> list[tuple[str, bool, bool]]:
        rows: list[tuple[str, bool, bool]] = []
        cursor: str | None = None
        while True:
            page = await self.service.list_target_connections(
                ctx, target, PageParams(limit=2, cursor=cursor)
            )
            rows += [(t.connection.id, t.assigned, t.restricted) for t in page.items]
            cursor = page.next_cursor
            if cursor is None:
                return rows

    def _resource(self, tenant: str, target: AssignmentTarget) -> TargetRef:
        ref = TargetRef(kind=target.target_kind, id=target.target_id)
        self.su.execute(
            "INSERT INTO m01_identity.resources (tenant_id, kind, id, created_by) "
            "VALUES (%s, %s, %s, 'usr_planted') ON CONFLICT DO NOTHING",
            (to_uuid(self.m01.tenant(tenant), "ten"), ref.kind, ref.id),
        )
        return ref

    async def add_target(
        self, tenant: str, target: AssignmentTarget, *, editors: Sequence[TenantContext]
    ) -> None:
        ref = self._resource(tenant, target)
        key = (self.m01.tenant(tenant), target.target_kind, target.target_id)
        self.targets.readers.setdefault(key, set())
        self.targets.editors.setdefault(key, set())
        for editor in editors:
            self.targets.readers[key].add(editor.actor.id)
            self.targets.editors[key].add(editor.actor.id)
            if editor.credential == "session":
                kind = target.target_kind
                await self.m01.share(ref, editor.actor.id, [f"{kind}.read", f"{kind}.edit"])

    async def let_read_target(
        self, tenant: str, target: AssignmentTarget, ctx: TenantContext
    ) -> None:
        ref = self._resource(tenant, target)
        key = (self.m01.tenant(tenant), target.target_kind, target.target_id)
        self.targets.readers.setdefault(key, set()).add(ctx.actor.id)
        if ctx.credential == "session":
            await self.m01.share(ref, ctx.actor.id, [f"{target.target_kind}.read"])

    async def let_read_connection(self, connection_id: str, ctx: TenantContext) -> None:
        if ctx.credential != "session":
            # M1 records shares for users and teams; an API key holds none (``_may_use``).
            raise AssertionError("an API key cannot be given connection.read by a share")
        await self.m01.share(
            TargetRef(kind="connection", id=connection_id), ctx.actor.id, ["connection.read"]
        )

    async def name_connection(
        self, tenant: str, target: AssignmentTarget, connection_id: str
    ) -> None:
        key = (self.m01.tenant(tenant), target.target_kind, target.target_id)
        self.targets.named.setdefault(key, set()).add(connection_id)


class _Admitted(Exception):
    """Raised inside the rolled-back probe once the restricted row was written."""


class _Hooked:
    """M5's two reads as the vault calls them, with the suite's hooks placed between the vault's
    steps: the second ask of a request, and ``record_first_use`` before and after it answers."""

    def __init__(self, harness: "RealM03AssignmentsHarness", inner: Any, method: str) -> None:
        self._h = harness
        self._inner = inner
        self._method = method

    async def _asked(self, *args: Any) -> Any:
        self._h.asks += 1
        if self._h.asks == 2 and self._h.before_second is not None:
            await self._h.before_second()
        return await getattr(self._inner, self._method)(*args)

    async def get_connection(self, ctx: TenantContext, connection_id: str) -> ConnectionInfo:
        result: ConnectionInfo = await self._asked(ctx, connection_id)
        return result

    async def secret_connection(self, ctx: TenantContext, server_id: str) -> Any:
        return await self._asked(ctx, server_id)

    async def record_first_use(
        self, ctx: TenantContext, connection_id: str, assignment_id: str
    ) -> None:
        if self._h.before_first_use is not None:
            await self._h.before_first_use()
        failure = self._h.first_use_failure
        if failure is not None:
            self._h.first_use_failure = None
            if failure == "unavailable":
                raise ApiError("platform.unavailable", status=503)
            raise ConnectionResetError("planted: the database went away")
        await self._h.service.record_first_use(ctx, connection_id, assignment_id)
        if self._h.after_first is not None:
            await self._h.after_first()


class _NoProviders:
    async def get_provider_secret_handle(self, ctx: TenantContext, provider_id: str) -> None:
        raise AssertionError("no provider key is read in this suite")


class RealM03AssignmentsHarness(RealAssignmentsHarness):
    """``M03AssignmentsHarness``: the real vault over the real M5, whose two reads (connection and
    MCP server) the vault asks through ``_Hooked`` so a removal can be placed between its steps."""

    secret_value = PLANT

    def __init__(self, install: Install, database: str, key_dir: Path, files_dir: Path) -> None:
        super().__init__(install, database, key_dir, files_dir)
        self.asks = 0
        self.before_second: Hook | None = None
        self.before_first_use: Hook | None = None
        self.after_first: Hook | None = None
        self.first_use_failure: Literal["unavailable", "lost"] | None = None

    async def start(self) -> None:
        await super().start()
        hooked = _Hooked(self, self.service, "get_connection")
        self.vault.use_run_credentials(
            identity=PostgresCredentials(self.engine),
            providers=_NoProviders(),  # type: ignore[arg-type]
            connections=hooked,  # type: ignore[arg-type]
        )
        self.vault.use_mcp_secrets(_Hooked(self, self.mcp_routes, "secret_connection"))  # type: ignore[arg-type]

    async def bound(
        self,
        tenant: str,
        target: AssignmentTarget,
        way: Literal["connection", "mcp"],
        *,
        restricted: bool,
    ) -> tuple[TenantContext, str, str]:
        owner = await self.context(tenant, "session", "builder")
        conn = await self.create_connection(
            owner, "http_api_key", name="Planted key", restricted=restricted
        )
        ref = f"{target.target_kind}:{target.target_id}:1"
        if way == "connection":
            return await self.run_of(tenant, ref, [conn]), conn, conn
        server = await self.register_server(owner, conn)
        run = await self.run_of(tenant, ref, [], tool_ids=[f"{server}.lookup"])
        return run, conn, server

    async def fresh_run(self, tenant: str, target: AssignmentTarget) -> TenantContext:
        return await self.run_of(tenant, f"{target.target_kind}:{target.target_id}:1")

    async def credential(
        self, run: TenantContext, way: Literal["connection", "mcp"], named: str
    ) -> SecretValue:
        self.asks = 0
        if way == "connection":
            return await self.vault.credential_for_broker(run, named)
        return await self.vault.credential_for_broker_mcp(run, named)

    async def first_use_audits(self, tenant: str) -> int:
        return sum(1 for e in await self.audit(tenant) if e.action == "connection.first_use")

    def between_read_and_second_check(self, hook: Hook | None) -> None:
        self.before_second = hook

    def between_second_check_and_first_use(self, hook: Hook | None) -> None:
        self.before_first_use = hook

    def after_first_use(self, hook: Hook | None) -> None:
        self.after_first = hook

    async def fail_next_first_use(self, how: Literal["unavailable", "lost"]) -> None:
        self.first_use_failure = how

    def secret_reads(self) -> int:
        return sum(1 for e in self.vault_audit if e.action == "vault.secret.used")


class RealAssignmentWritesHarness(RealAssignmentsHarness):
    """``M05AssignmentWritesHarness`` (release 2, slice 1c): release 1's harness, with the writes
    called as the routes call them (``tools_router``'s handlers are one line each over these
    methods; ``tests/m05/test_assignment_routes.py`` drives the HTTP routes themselves). Nothing is
    planted on the write path: rows, assignments, audit entries and events are the real M5's.
    The target read stays planted (``PlantedTargets``), as in release 1."""

    def _label(self, tenant_id: str) -> str:
        for label, known in self.m01._tenants.items():
            if known == tenant_id:
                return label
        raise AssertionError(f"no harness tenant {tenant_id}")

    async def assign_connection(
        self, ctx: TenantContext, connection_id: str, target: AssignmentTarget
    ) -> tuple[str, str]:
        answer = await self.service.assign_connection(ctx, connection_id, target)
        return answer.target_id, answer.assigned_by

    async def unassign_connection(
        self, ctx: TenantContext, connection_id: str, target: AssignmentTarget
    ) -> None:
        await self.service.unassign_connection(ctx, connection_id, target)

    def _request(
        self, kind: str, name: str, assign_to: Sequence[AssignmentTarget]
    ) -> CreateConnectionRequest:
        """The body as the route reads it: a request the model refuses is ``request.validation``,
        which is the answer the route gives it."""
        self._made += 1
        secret: dict[str, Any] | None
        settings: dict[str, Any] | None
        if kind == "http_api_key":
            secret = {"api_key": self.secret_value}
            settings = {"base_url": f"https://api-{self._made}.assign.example"}
        elif kind == "http_bearer":
            secret = {"token": self.secret_value}
            settings = {"base_url": f"https://api-{self._made}.assign.example"}
        elif kind == "imap_smtp":
            secret = {"username": "planted@mail.example", "password": self.secret_value}
            settings = {"imap_host": "imap.mail.example", "smtp_host": "smtp.mail.example"}
        else:  # an OAuth kind: no secret until consent
            secret, settings = None, None
        body: dict[str, Any] = {"name": name, "kind": kind}
        if secret is not None:
            body["secret"] = secret
        if settings is not None:
            body["settings"] = settings
        if assign_to:
            body["assign_to"] = [t.model_dump() for t in assign_to]
        try:
            return CreateConnectionRequest.model_validate(body)
        except ValidationError:
            raise ApiError("request.validation", status=422) from None

    async def create_as_released(
        self,
        ctx: TenantContext,
        kind: str,
        *,
        name: str = "Planted key",
        assign_to: Sequence[AssignmentTarget] = (),
    ) -> str:
        created = await self.service.create(ctx, self._request(kind, name, assign_to))
        return str(created.id)

    async def connection_ids(self, tenant: str) -> set[str]:
        rows = self.su.execute(
            "SELECT id FROM m05_tools.connections WHERE tenant_id = %s",
            (to_uuid(self.m01.tenant(tenant), "ten"),),
        ).fetchall()
        return {from_uuid(r[0], "conn") for r in rows}

    async def secret_count(self, tenant: str) -> int:
        row = self.su.execute(
            "SELECT count(*) FROM m03_vault.secrets "
            "WHERE tenant_id = %s AND name LIKE 'connection:%%'",
            (to_uuid(self.m01.tenant(tenant), "ten"),),
        ).fetchone()
        assert row is not None
        return int(row[0])

    async def assigned(self, tenant: str, connection_id: str) -> set[AssignmentTarget]:
        rows = self.su.execute(
            "SELECT target_kind, target_id FROM m05_tools.connection_assignments "
            "WHERE tenant_id = %s AND connection_id = %s",
            (to_uuid(self.m01.tenant(tenant), "ten"), to_uuid(connection_id, "conn")),
        ).fetchall()
        return {AssignmentTarget(target_kind=r[0], target_id=r[1]) for r in rows}

    async def is_restricted(self, tenant: str, connection_id: str) -> bool:
        row = self.su.execute(
            "SELECT assignment_required FROM m05_tools.connections "
            "WHERE tenant_id = %s AND id = %s",
            (to_uuid(self.m01.tenant(tenant), "ten"), to_uuid(connection_id, "conn")),
        ).fetchone()
        assert row is not None, connection_id
        return bool(row[0])

    async def credential_of(self, person: TenantContext, kind: str) -> TenantContext:
        """A live credential of ``kind`` carrying what ``person`` could give it: their own API key
        (at their role), a run, the assistant's run on their behalf (whose operation list names
        both writes, so only the kind refuses it), and their tenant's delegation, job, approval
        link and file link, each resolved through M1's real resolver."""
        label = self._label(person.tenant_id)
        if kind == "api_key":
            for role in ("admin", "builder"):
                try:
                    _, value = await self.m01.create_api_key(
                        person, role, self.m01.now() + timedelta(days=1)
                    )
                except ApiError:
                    continue
                return await self.m01.resolve_bearer(value)
            raise AssertionError("the person could mint no key")
        if kind == "assistant":
            run_id = new_id("run")
            scope = RunScope(
                version_ref="assistant:assistant:1",
                started_by=person.actor.id,
                bound_connection_ids=frozenset(),
                providers=frozenset(),
                child_refs=frozenset(),
                on_behalf_of_user_id=person.actor.id,
                allowed_operations=frozenset({"assignConnection", "unassignConnection"}),
            )
            await self.m01.record_run_scope(person, run_id, scope)
            ctx: TenantContext = (await self.m01.claim_run(label, run_id)).ctx
            assert ctx.credential == "run" and ctx.actor.id == person.actor.id, ctx
            return ctx
        made = await self.m01.context(label, kind)  # type: ignore[arg-type]
        assert made.credential == kind, (made.credential, kind)
        return made
