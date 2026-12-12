# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RealAgentsHarness``: the real M6 on a real database (the thin slice's S3, oaf-api#291).

What is real, and it is most of it:

* **M6** — ``PostgresAgents`` over ``m06_agents``, its migration, its tenant wall and both of its
  policies, reached as ``oaf_app`` through the kernel's ``scoped_transaction``. The database
  refuses what the service refuses, which is the half a service test cannot make for itself.
* **M1** — ``RealM01Harness``: credentials, the admission that resolves them, and the real
  ``authorize`` over M06's declared actions.
* **M13** — the real ``PostgresAuditLog``: the entries M6 writes land in the tenant's own stream,
  so "every write audited" is read back out of the table rather than off a spy.

What stands in, and why:

* **M4** is ``StubModels``. M6 asks it two questions at publish -- does this model exist in this
  tenant's catalogue, and what protocol does its provider speak -- and both are M4's contract
  operations, whose own correctness is ``tests/m04``'s subject. Standing M4 up here would mean a
  real vault, a real master key and the egress double, to answer two lookups. What matters to M6
  is what it does with each answer, which is what the stub makes it possible to drive: a model
  that is missing, and a provider whose protocol the engine cannot speak.
* **M7** is a real descriptor tuple, not a stub. ``validate_settings`` and ``get_engine`` are pure
  kernel functions over data, so there is nothing to fake: the harness hands M6 the descriptors a
  release would and the real check runs.
* **M5** is half real. The catalogue is the real ``StaticToolCatalogue`` over the shipped
  built-in tools, so pins are the ones a release freezes. Connections are ``StubConnections``:
  publish asks M5 two questions about the ``git`` setting's connection -- may this caller use it
  (``check_usable``) and what kind is it (``get_connection``) -- and their correctness is
  ``tests/m05``'s subject, over the real vault this harness does not stand up. What matters here
  is what M6 does with each answer, which the stub makes drivable: a connection this caller may
  not use, one that does not exist, and one of another kind.
* **Time**: the service's clock is this harness's, so ``advance`` moves it. Nothing in the slice's
  lock depends on a clock (slice amendment S0-5: no expiry, no renewal), so this exists for the
  audit entries' ``at`` and for whichever later task brings expiry.
"""

import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, Literal

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m02_tenancy import ACTIONS as M02_ACTIONS
from oaf_kernel.contracts.m04_providers import ModelDefaults
from oaf_kernel.contracts.m05_tools import AssignmentTarget, ConnectionInfo, ToolDescriptor
from oaf_kernel.contracts.m06_agents import ACTIONS as M06_ACTIONS
from oaf_kernel.contracts.m07_engines import EngineDescriptor
from oaf_kernel.contracts.m09_orchestrator import Run, StartRunRequest
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.db import create_engine
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.providers.types import ModelCapabilities, ModelInfo, ProviderProtocol
from oaf_kernel.testing.harness import Role

from oaf_api.db.guard.manifest import MAINT
from oaf_api.m05_tools.catalogue import StaticToolCatalogue
from oaf_api.m06_agents.events import record_test_run
from oaf_api.m06_agents.service import PostgresAgents
from oaf_api.m06_agents.tests import PostgresAgentTests
from oaf_api.m06_agents.threads import PostgresThreads
from oaf_api.m06_agents.types import AgentDraftChange, AgentMemory, AgentModelChoice, EngineChoice
from oaf_api.m06_agents.upgrade import AgentUpgradeCheck
from oaf_api.m13_observability.audit import PostgresAuditLog
from tests.dbsupport import Install, url_for
from tests.m01.harness import RealM01Harness, sha256

#: The engine the slice's agents name, as the release's descriptor file lists it. ``openai_chat``
#: and ``anthropic_messages`` only: ``bedrock_converse`` is left out until SigV4 lands (slice
#: amendment S0-6), which is exactly what makes
#: ``test_publish_refuses_provider_protocol_engine_lacks`` a test of the real rule and not of a
#: value invented for it.
MINIMAL = EngineDescriptor(
    engine_id="minimal",
    version="1.0.0",
    image_digest="sha256:" + "a" * 64,
    supported_settings=frozenset({"max_turns"}),
    supported_provider_protocols=frozenset({"openai_chat", "anthropic_messages"}),
)

#: Slice 2's engine (S10-4): ``minimal@0.2.0``, whose one setting is ``git`` and which may use a
#: workspace and a checkout. The descriptor the release's ``engines.json`` lists for slice 2.
MINIMAL_GIT = EngineDescriptor(
    engine_id="minimal",
    version="0.2.0",
    image_digest="sha256:" + "b" * 64,
    supported_settings=frozenset({"git"}),
    supported_provider_protocols=frozenset({"openai_chat", "anthropic_messages"}),
    needs_workspace=True,
    needs_git_checkout=True,
)

#: Slices 3 and 4's engine (S30-4): ``minimal@0.3.0``, which renders a run's conversation and so
#: lists ``memory.conversation``, the one descriptor setting publish admits conversation memory on.
MINIMAL_MEMORY = EngineDescriptor(
    engine_id="minimal",
    version="0.3.0",
    image_digest="sha256:" + "c" * 64,
    supported_settings=frozenset({"git", "memory.conversation"}),
    supported_provider_protocols=frozenset({"openai_chat", "anthropic_messages"}),
    needs_workspace=True,
    needs_git_checkout=True,
)

#: The installation's service names the harness's M6 is built with, as ``create_app`` passes
#: ``platform_service_names``: an agent's allowed host may name none of them.
PLATFORM_NAMES = frozenset({"api", "auth", "runner", "orchestrator", "db", "platform.example.net"})

#: The provider and model the harness's stub M4 knows, and the protocol it speaks.
STUB_PROVIDER = "prv_" + "1" * 32
STUB_MODEL = "stub-1"
#: A second model of the same provider that can call tools (``ModelCapabilities.tools``).
STUB_TOOLS_MODEL = "stub-tools"


class StubModels:
    """M6's ``ModelLookup``, answering for one provider and one model by default.

    ``protocol`` is settable so a test can make the provider speak something the engine does not;
    ``models`` is a set so a test can make the chosen model simply not exist. Both are the two
    answers M4 really gives, and nothing else about M4 is modelled here.
    """

    def __init__(self) -> None:
        self.models: dict[tuple[str, str], ModelInfo] = {
            (STUB_PROVIDER, STUB_MODEL): ModelInfo(
                provider_id=STUB_PROVIDER,
                model_name=STUB_MODEL,
                capabilities=ModelCapabilities(),
                context_window=8192,
            ),
            (STUB_PROVIDER, STUB_TOOLS_MODEL): ModelInfo(
                provider_id=STUB_PROVIDER,
                model_name=STUB_TOOLS_MODEL,
                capabilities=ModelCapabilities(tools=True),
                context_window=8192,
            ),
        }
        self.protocol: ProviderProtocol = "openai_chat"
        self.asked: list[tuple[str, str]] = []
        #: M4's ``get_defaults``: none set, as for a tenant that never chose one.
        self.defaults = ModelDefaults()
        #: A provider that speaks something other than ``protocol``.
        self.protocols: dict[str, ProviderProtocol] = {}
        #: Each provider's name, as ``listProviders`` answers it.
        self.names: dict[str, str] = {}

    async def get_model(self, ctx: TenantContext, provider_id: str, model_name: str) -> ModelInfo:
        self.asked.append((provider_id, model_name))
        if provider_id not in {p for p, _ in self.models}:
            # M4 loads the provider first: a malformed id or one naming no provider of the tenant
            # is ``provider.not_found`` (``_names_nothing``), before any model is looked up.
            raise ApiError("provider.not_found", status=404)
        found = self.models.get((provider_id, model_name))
        if found is None:
            # M4's own answer for a model this tenant's catalogue does not list.
            raise ApiError("model.not_found", status=404)
        return found

    async def get_provider_protocol(self, ctx: TenantContext, provider_id: str) -> ProviderProtocol:
        if provider_id not in {p for p, _ in self.models}:
            raise ApiError("provider.not_found", status=404)
        return self.protocols.get(provider_id, self.protocol)

    async def get_defaults(self, ctx: TenantContext) -> ModelDefaults:
        return self.defaults

    async def list_provider_names(self, ctx: TenantContext) -> list[tuple[str, str]]:
        """M4's ``listProviders``: one name per provider the catalogue holds."""
        return [(p, self.names.get(p, "Stub")) for p in dict.fromkeys(p for p, _ in self.models)]

    def add(
        self,
        provider_id: str,
        model_name: str,
        *,
        context_window: int | None = 8192,
        capabilities: ModelCapabilities | None = None,
    ) -> None:
        """Another model in the tenant's catalogue."""
        self.models[(provider_id, model_name)] = ModelInfo(
            provider_id=provider_id,
            model_name=model_name,
            capabilities=capabilities or ModelCapabilities(),
            context_window=context_window,
        )


class StubFiles:
    """M18's ``get_file`` as M6 asks it: under the caller's own context. ``readable`` holds the
    ``(tenant, user, file)`` triples M18 would admit; anything else is ``file.not_found``, M18's
    one answer for a missing file and an unreadable one. Which files a user may read is
    ``tests/m18``'s subject; what is measured here is that M6 asks, as the caller, and stops.

    One stub for both callers M6 makes of M18: a knowledge file source and an agent's avatar
    (oaf-api#487), which the contract says is the same reader asked the same way.
    """

    def __init__(self) -> None:
        self.readable: set[tuple[str, str, str]] = set()
        self.asked: list[tuple[str, str, str]] = []

    async def get_file(self, ctx: TenantContext, file_id: str) -> object:
        key = (ctx.tenant_id, ctx.actor.id, file_id)
        self.asked.append(key)
        if key not in self.readable:
            raise ApiError("file.not_found", status=404)
        return SimpleNamespace(name="planted.pdf")

    def allow(self, ctx: TenantContext, file_id: str) -> str:
        """Make ``file_id`` one this context's user may read, and answer it."""
        self.readable.add((ctx.tenant_id, ctx.actor.id, file_id))
        return file_id


class StubConnections:
    """M6's ``ConnectionChecks``: the connections of every tenant this harness made, by id.

    ``add`` makes one; ``usable`` is the set a caller may use (M1's ``connection.use``, decided
    in M5); ``checked`` records every ``check_usable`` call so a test can see publish asked.
    The two refusals are M5's own codes for the two cases (``tests/m05`` measures M5 making them).
    """

    def __init__(self) -> None:
        self.infos: dict[str, ConnectionInfo] = {}
        self.usable: set[str] = set()
        #: A connection usable only by the users this answers yes for (the suite's "created by").
        self.usable_by: dict[str, Callable[[str], bool]] = {}
        self.checked: list[list[str]] = []
        self.targets: list[AssignmentTarget | None] = []
        self.bindable_checked: list[tuple[list[str], bool]] = []

    def add(
        self,
        kind: str = "github_token",
        *,
        usable: bool = True,
        enters_box: bool = False,
        usable_by: Callable[[str], bool] | None = None,
    ) -> str:
        connection_id = new_id("conn")
        self.infos[connection_id] = ConnectionInfo(
            connection_id=connection_id,
            name="Website repo",
            kind=kind,
            status="untested",
            repository="acme/website",
            secret_hosts=("api.github.com", "github.com"),
            enters_box=enters_box,
            secret_id=new_id("sec"),
        )
        if usable:
            self.usable.add(connection_id)
        if usable_by is not None:
            self.usable_by[connection_id] = usable_by
        return connection_id

    async def check_usable(
        self, ctx: TenantContext, connection_ids: list[str], target: AssignmentTarget | None
    ) -> None:
        # OpenAgenticFramework#671: the agent or workflow M5 is asked about, recorded.
        self.targets.append(target)
        self.checked.append(list(connection_ids))
        for connection_id in connection_ids:
            if connection_id not in self.infos:
                raise ApiError("connection.not_found", status=404)
            if connection_id not in self.usable:
                raise ApiError("connection.use_forbidden", status=403)
            decides = self.usable_by.get(connection_id)
            if decides is not None and not decides(ctx.actor.id):
                raise ApiError("connection.use_forbidden", status=403)

    async def get_connection(self, ctx: TenantContext, connection_id: str) -> ConnectionInfo:
        found = self.infos.get(connection_id)
        if found is None:
            raise ApiError("connection.not_found", status=404)
        return found

    async def check_bindable_on_runner(
        self, ctx: TenantContext, connection_ids: list[str], remote: bool
    ) -> None:
        """M5's ``check_bindable_on_runner`` over the stub's rows (ADR 0017 point 12)."""
        self.bindable_checked.append((list(connection_ids), remote))
        for connection_id in connection_ids:
            found = await self.get_connection(ctx, connection_id)
            if remote and found.enters_box:
                raise ApiError("connection.enters_box_on_remote_runner", status=409)


class StubPins:
    """M6's ``ProviderPins``, standing in for M4's ``hold_providers_for_pin`` over ``StubModels``:
    a pinned provider the stub M4 does not know is ``provider.not_found``, as M4 answers. The real
    lock and its race with ``deleteProvider`` are measured over the real M4 in
    ``tests/m04/test_defaults.py``."""

    def __init__(self, models: StubModels) -> None:
        self._models = models
        self.held: list[list[str]] = []

    async def hold_providers_for_pin(
        self, conn: object, ctx: TenantContext, provider_ids: Sequence[str]
    ) -> None:
        self.held.append(list(provider_ids))
        known = {p for p, _ in self._models.models}
        if any(p not in known for p in provider_ids):
            raise ApiError("provider.not_found", status=404)


class StubEngines:
    """The release's engine descriptors, as M6 reads them at start."""

    def __init__(self, descriptors: Sequence[EngineDescriptor] = (MINIMAL,)) -> None:
        self.descriptors_ = tuple(descriptors)

    def descriptors(self) -> Sequence[EngineDescriptor]:
        return self.descriptors_

    def add(self, descriptor: EngineDescriptor) -> None:
        """A release that ships one more engine version while the process runs, which is how
        P4S-39's pin is tested: what a published version pinned must not move under it."""
        self.descriptors_ = (*self.descriptors_, descriptor)


class RecordingTriggers:
    """M11's ``set_triggers_enabled_for`` as M6 calls it after a publish, a roll back or a stop
    (OpenAgenticFramework#597): every call, per agent, as ``(version, enabled)``."""

    def __init__(self) -> None:
        self.moves: dict[str, list[tuple[int, bool]]] = {}

    async def set_triggers_enabled_for(
        self, ctx: TenantContext, target: TriggerTarget, enabled: bool
    ) -> None:
        self.moves.setdefault(target.id, []).append((target.version, enabled))


class FakeM9:
    """M9's ``start_run`` and ``get_run`` as M6's tests call them (oaf-orchestrator's internal
    listener, in memory): a started run is ``queued`` until ``end`` says how it ended. ``started``
    is every ``StartRunRequest`` in order, with the credential kind that sent it."""

    def __init__(self) -> None:
        self.runs: dict[str, Run] = {}
        self.started: list[tuple[str, StartRunRequest]] = []

    async def start_run(self, ctx: TenantContext, request: StartRunRequest) -> Run:
        self.started.append((ctx.credential, request))
        run_id = new_id("run")
        run = Run(
            id=run_id,
            kind="agent",
            definition=request.definition,
            status="queued",
            status_reason=None,
            failed_step=None,
            limit_hit=None,
            parent_run_id=None,
            root_run_id=run_id,
            awaited=False,
            trigger=None,
            started_by=ctx.actor,
            test=request.test,
            summary_only=False,
            long_lived=False,
            untrusted_input_seen=False,
            input=request.input,
            output=None,
            data_kept=True,
            started_at=None,
            ended_at=None,
        )
        self.runs[run_id] = run
        return run

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run:
        found = self.runs.get(run_id)
        if found is None:
            raise ApiError("run.not_found", status=404)
        return found

    def end(
        self,
        run_id: str,
        *,
        status: str = "succeeded",
        output: dict[str, object] | None = None,
        summary_only: bool = False,
    ) -> Run:
        run = self.runs[run_id].model_copy(
            update={
                "status": status,
                "output": None if summary_only else output,
                "input": None if summary_only else self.runs[run_id].input,
                "summary_only": summary_only,
                "data_kept": not summary_only,
                "ended_at": datetime.now(UTC),
            }
        )
        self.runs[run_id] = run
        return run


def maint_password(install: Install) -> str:
    """``oaf_maint``'s password: printed once by bootstrap, never on the secrets volume (as
    ``tests/m08/harness.py`` reads it)."""
    install.ensure()
    return [line for line in install.operator_output.splitlines() if line.strip()][-1].strip()


class RealAgentsHarness:
    kind: Literal["in_process"] = "in_process"

    def __init__(self, install: Install, database: str) -> None:
        self.install = install
        self.database = database
        self.m01 = RealM01Harness(install, database)
        self.su = self.m01.su
        self.engine = self.m01.engine
        self.models = StubModels()
        self.engines = StubEngines()
        self.tools = StaticToolCatalogue()
        self.connections = StubConnections()
        self.pins = StubPins(self.models)
        self.files = StubFiles()
        self._offset = timedelta()
        self.service: PostgresAgents
        self.m9 = FakeM9()
        self.triggers = RecordingTriggers()
        self.tests: PostgresAgentTests
        self._maint: Any = None

    def now(self) -> datetime:
        return datetime.now(UTC) + self._offset

    async def start(self) -> None:
        self.audit = PostgresAuditLog(self.engine, self.m01.authorizer)
        self.m01.registry.declare(M06_ACTIONS)
        # M2's ``tenancy.export`` (owner): the action the owner export is checked with.
        self.m01.registry.declare(M02_ACTIONS)
        self.service = PostgresAgents(
            self.engine,
            self.audit,
            self.m01.authorizer,
            self.models,
            self.engines,
            tools=self.tools,
            connections=self.connections,
            pins=self.pins,
            scopes=self.m01.credentials,
            platform_names=PLATFORM_NAMES,
            clock=self.now,
            triggers=self.triggers,
        )
        # M18, as ``create_app`` binds it after M6 is built (oaf-api#487).
        self.service.use_files(self.files)
        self.tests = PostgresAgentTests(self.engine, self.service, runs=self.m9, clock=self.now)
        # The ``run.run.*`` event job's login: the event worker's.
        self.worker = create_engine(self.install.url("oaf_worker", self.database))

    def upgrade_check(self) -> AgentUpgradeCheck:
        """M6's upgrade check as M17's command runs it: as ``oaf_maint``, with no credential, on
        this database (standing in for the dry-run copy)."""
        if self._maint is None:
            self._maint = create_engine(url_for(MAINT, maint_password(self.install), self.database))
        return AgentUpgradeCheck(self._maint)

    async def close(self) -> None:
        if self._maint is not None:
            await self._maint.dispose()
        await self.worker.dispose()
        await self.m01.close()

    async def end_test_run(
        self,
        tenant: str,
        run_id: str,
        *,
        status: str = "succeeded",
        output: dict[str, object] | None = None,
    ) -> int:
        """M9 ends the run, and the M6 event job records it: ``record_test_run`` as the event
        worker's login under a ``job`` credential of the run's tenant."""
        run = self.m9.end(run_id, status=status, output=output)
        job = await self.context(tenant, "job")
        return await record_test_run(self.worker, job, run)

    # --- ContractHarness --------------------------------------------------------------------

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        return await self.m01.context(tenant, kind, role)

    async def advance(self, delta: timedelta) -> None:
        """Move the service's clock; the credentials move with it, for the reason M4's harness
        records -- the database clock cannot be moved and an expired credential is refused by
        ``oaf.current_tenant()``, so a session dying mid-test would be the harness's fault."""
        self._offset += delta
        self.su.execute(
            "UPDATE oaf.credentials SET expires_at = expires_at + %s WHERE expires_at IS NOT NULL",
            (delta,),
        )

    # --- reading behind the wall ------------------------------------------------------------

    def audit_actions(self, tenant: str) -> list[str]:
        """The actions M6 recorded in this tenant's stream, oldest first, read as the cluster
        administrator: a test about what was audited must not depend on M13's own read path."""
        rows = self.su.execute(
            "SELECT action FROM m13_observability.audit_entries "
            "WHERE tenant_id = %s AND action LIKE 'agents.%%' ORDER BY at, action",
            (to_uuid(self.m01.tenant(tenant), "ten"),),
        ).fetchall()
        return [r[0] for r in rows]

    def stored_definition(self, agent_row_id: uuid.UUID, version: int) -> dict[str, object]:
        """One frozen definition straight out of the table, wall bypassed."""
        row = self.su.execute(
            "SELECT definition FROM m06_agents.agent_versions WHERE agent_id = %s AND version = %s",
            (agent_row_id, version),
        ).fetchone()
        assert row is not None, (agent_row_id, version)
        return dict(row[0])

    def add_tool(self, tool_id: str, schema_version: int) -> None:
        """A read tool at ``schema_version`` in the harness's catalogue, beside the built-in ones:
        a new schema version of an existing tool is allowed, which is what a release that ships
        a newer tool does to a catalogue a published version already pinned from."""
        self.tools._versions.setdefault(tool_id, {})[schema_version] = ToolDescriptor(
            tool_id=tool_id,
            name=tool_id,
            schema_version=schema_version,
            input_schema={"type": "object"},
            output_schema={"type": "object"},
            effect="read",
            source="builtin",
        )

    def row_id(self, agent_id: str) -> uuid.UUID:
        return to_uuid(agent_id, "agt")

    def pin_as_child(self, run_ctx: TenantContext, agent_id: str) -> None:
        """Record a run scope naming ``agent_id`` as a pinned child of ``run_ctx``'s run.

        M9 writes this row in service (``M01.record_run_scope``, S2); the slice defers the
        ``pinned_child`` scope, so nothing in this release writes one and the test plants it. That
        is the whole of what ``run_scope="pinned_child"`` is decided from, so planting it is what
        makes the admitted direction measurable at all -- without it only the refusal could be
        tested, and a check that only ever refuses is indistinguishable from one that is broken.
        """
        self.su.execute(
            "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
            "child_refs) VALUES (%s, %s, %s, 'usr_planted', %s) "
            "ON CONFLICT (tenant_id, run_id) DO UPDATE SET child_refs = EXCLUDED.child_refs",
            (
                to_uuid(run_ctx.tenant_id, "ten"),
                to_uuid(run_ctx.actor.id, "run"),
                f"agent:{agent_id}:1",
                [agent_id],
            ),
        )

    def plant_running(self, run_ctx: TenantContext, agent_id: str, version: int) -> None:
        """Record the scope M9 writes at start for a run of ``agent_id`` (its ``version_ref``, and
        no children), the shape ``oaf-orchestrator``'s ``start_run`` records."""
        self.su.execute(
            "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
            "child_refs) VALUES (%s, %s, %s, 'usr_planted', %s)",
            (
                to_uuid(run_ctx.tenant_id, "ten"),
                to_uuid(run_ctx.actor.id, "run"),
                f"agent:{agent_id}:{version}",
                [],
            ),
        )

    async def test_run_context(
        self, tenant: str, agent_id: str, snapshot_id: str, children: Sequence[str] = ()
    ) -> TenantContext:
        """A ``run`` credential of a test run of ``snapshot_id``: the scope M9 records for one
        (``version_ref = agent:<agt_…>:<snap_…>``, oaf-orchestrator's ``agent_runs.scope``)."""
        run = await self.context(tenant, "run")
        self.su.execute(
            "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
            "agent_id, child_refs) VALUES (%s, %s, %s, 'usr_planted', %s, %s)",
            (
                to_uuid(run.tenant_id, "ten"),
                to_uuid(run.actor.id, "run"),
                f"agent:{agent_id}:{snapshot_id}",
                agent_id,
                list(children),
            ),
        )
        return run

    def version_count(self, agent_row_id: uuid.UUID) -> int:
        row = self.su.execute(
            "SELECT count(*) FROM m06_agents.agent_versions WHERE agent_id = %s",
            (agent_row_id,),
        ).fetchone()
        assert row is not None
        return int(row[0])


class RealThreadsHarness(RealAgentsHarness):
    """``M06ThreadsHarness`` over the real M6 (S32): ``PostgresThreads`` on the same database, the
    real M1 deciding who a credential is, and agents created and published through the real
    service on ``minimal@0.3.0`` with conversation memory on.

    Planted, and why: an API key's creator is set on M1's own row (``api_keys.created_by``), because
    the suite hands an *operator* to ``api_key_context`` and only an admin may mint a key; and a
    run's scope is written as M9 writes it at start (``M01.record_run_scope``), naming its thread.
    """

    def __init__(self, install: Install, database: str) -> None:
        super().__init__(install, database)
        self.engines = StubEngines((MINIMAL, MINIMAL_GIT, MINIMAL_MEMORY))
        self.threads: PostgresThreads

    async def start(self) -> None:
        await super().start()
        self.threads = PostgresThreads(self.engine, self.m01.authorizer)

    def _label(self, tenant_id: str) -> str:
        for label, known in self.m01._tenants.items():
            if known == tenant_id:
                return label
        raise AssertionError(f"not a tenant of this harness: {tenant_id}")

    def _email(self, ctx: TenantContext) -> str:
        row = self.su.execute(
            "SELECT email FROM m01_identity.users WHERE id = %s", (to_uuid(ctx.actor.id, "usr"),)
        ).fetchone()
        assert row is not None, ctx.actor.id
        return str(row[0])

    async def memory_agent(self, tenant: str, *, conversation: bool = True) -> str:
        """A new agent of ``tenant``, published by a new owner on ``minimal@0.3.0``."""
        owner = await self.context(tenant, "session", "owner")
        agent = await self.service.create_agent(owner, "Chat helper", None)
        agent = await self.service.update_agent_draft(
            owner,
            agent.id,
            agent.revision,
            AgentDraftChange(
                prompt="Answer briefly.",
                model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
                engine=EngineChoice(
                    engine_id=MINIMAL_MEMORY.engine_id, version=MINIMAL_MEMORY.version
                ),
                memory=AgentMemory(conversation=conversation),
            ),
        )
        await self.service.publish_agent(owner, agent.id, agent.revision)
        return agent.id

    def share_agent(self, user: TenantContext, agent_id: str) -> None:
        """Share ``agent_id`` with ``user`` for ``agent.read`` (M1's ``shares``), planted: no
        sharing route exists in the slice, and ``agent.read`` below admin needs one."""
        self.su.execute(
            "INSERT INTO m01_identity.shares (tenant_id, target_kind, target_id, user_id, actions) "
            "VALUES (%s, 'agent', %s, %s, ARRAY['agent.read'])",
            (to_uuid(user.tenant_id, "ten"), agent_id, to_uuid(user.actor.id, "usr")),
        )

    # --- M06ThreadsHarness --------------------------------------------------------------------

    async def agent_id(self, ctx: TenantContext) -> str:
        return await self.memory_agent(self._label(ctx.tenant_id))

    async def api_key_context(self, creator: TenantContext) -> TenantContext:
        """A key minted by ``creator``'s user: its credential's subject is that user and its
        ``api_keys`` row names them as ``created_by``, as ``oaf.mint_api_key`` and
        ``createApiKey`` write them. Planted, because only an admin may mint a key and the suite
        hands an operator here."""
        user = to_uuid(creator.actor.id, "usr")
        value = self.m01._seed("api_key", creator.tenant_id, user, timedelta(days=1))
        row = self.su.execute(
            "SELECT credential_id, expires_at FROM oaf.credentials WHERE hash = %s",
            (sha256(value.get_secret_value()),),
        ).fetchone()
        assert row is not None
        self.su.execute(
            "INSERT INTO m01_identity.api_keys (tenant_id, id, name, role, expires_at, created_by) "
            "VALUES (%s, %s, 'planted key', 'operator', %s, %s)",
            (to_uuid(creator.tenant_id, "ten"), row[0], row[1], creator.actor.id),
        )
        return await self.m01.resolve_bearer(value)

    async def member_context(self, user: TenantContext, tenant: str) -> TenantContext:
        email = self._email(user)
        await self.m01.member(email, tenant, "operator")
        return await self.m01.member_context(email, tenant)

    async def run_context(self, tenant: str, thread_id: str) -> TenantContext:
        run = await self.context(tenant, "run")
        self.su.execute(
            "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
            "thread_id) VALUES (%s, %s, %s, 'usr_planted', %s)",
            (
                to_uuid(run.tenant_id, "ten"),
                to_uuid(run.actor.id, "run"),
                f"agent:{new_id('agt')}:1",
                thread_id,
            ),
        )
        return run
