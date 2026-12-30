# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``migrateAgentGeneration`` (contract M06 *Amendments (2026-12-10, OpenAgenticFramework#35)*,
ruling U6-12): a person moves a published version to a newer release generation, as a new
version, all or nothing.

**What moves.** The source version's frozen definition, never the draft. The engine id stays; the
engine version becomes the target generation's newest version of that id. Each ``oaf`` tool pin is
re-pinned to the version and digest the target lists for that package. Every other pin, the
configuration and the examples are copied as they are.

**The checks are publish's, against the target**, and every one runs before the answer: the new
engine version validates the settings for the pinned model and each fallback, and each re-pinned
tool must exist in the target's copy at its schema version. If anything is missing, nothing is
created and the answer is ``agent.migration_refused`` naming every gap ``{kind, name, detail}``.

**Tests run against the migrated definition.** Test runs take minutes and this is one request, so
the agent's tests run on a test snapshot of the candidate (frozen against the target, marked with
the source version): the first call that finds none freezes one, starts every test on it and
answers ``agent.tests_failed`` with ``tests_started``; a later call for the same candidate reads
those outcomes (``tests_pending`` while any is still running). A test with no passing outcome
there refuses, as in ``publishAgent``; ``override_failing_tests`` waives tests that ran and failed,
never tests that have not finished. Outcomes recorded on a candidate never count for
publishing the draft (``failing_tests``).

**One version at a time.** The version number and the move of the live version are taken under
``publishAgent``'s row lock and ``If-Match``, and the draft revision moves as a publish moves it, so
a migration and a publish racing on one agent never share a number: the second is stale.

**Never automatic.** Only this route calls it; no release step, backfill, sweep or self-check.
"""

import logging
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import PlatformPackage, ReleaseGeneration
from oaf_kernel.contracts.m06_agents import AgentEngineSettings, FrozenAgent, PinnedAgentTool
from oaf_kernel.contracts.m07_engines import EngineDescriptor, list_engines_in, validate_settings
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, StartRunRequest
from oaf_kernel.db import scoped_transaction
from oaf_kernel.definitions import ToolPin
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid
from oaf_kernel.testformat import TestCase
from sqlalchemy import text

from oaf_api.m05_tools.generation_collection import check_generation_storable
from oaf_api.m05_tools.release_generations import hold_generation
from oaf_api.m06_agents.service import (
    _AGENT_COLUMNS,
    CONVERSATION_SETTING,
    EVENT_PUBLISHED,
    NOTES_SETTING,
    PUBLISH,
    REASONING_SETTING,
    SCHEMA,
    SNAPSHOT_PREFIX,
    SNAPSHOT_REFERRER,
    TEST_PREFIX,
    PostgresAgents,
    _agent,
    _as_person,
    _hold_lifecycle,
    _json,
    _numeric_version,
    _target,
    _ten,
)
from oaf_api.m06_agents.types import Agent, AgentVersion
from oaf_api.trigger_repair import MARK_PENDING

__all__ = [
    "AgentMigrations",
    "Gap",
    "MigrationGenerations",
    "engine_gaps",
    "newest_engine",
    "repin_platform_tools",
]

logger = logging.getLogger(__name__)

AUDIT_MIGRATED = "agent.generation_migrated"
AUDIT_REFUSED = "agent.generation_migration_refused"
#: The ``oaf`` publisher: the platform packages a generation lists.
PLATFORM_PUBLISHER = "oaf"


class MigrationGenerations(Protocol):
    """M05's generation reads, and the tools one stored platform package copy declares."""

    async def get_release_generation(
        self, ctx: TenantContext, generation: str
    ) -> ReleaseGeneration: ...

    async def current_release_generation(self, ctx: TenantContext) -> ReleaseGeneration: ...

    async def package_tools(
        self, ctx: TenantContext, package: PlatformPackage
    ) -> frozenset[tuple[str, int]]: ...

    async def package_tool_schemas(
        self, ctx: TenantContext, package: PlatformPackage
    ) -> dict[tuple[str, int], dict[str, Any]]: ...


class TestRuns(Protocol):
    async def start_run(self, ctx: TenantContext, request: StartRunRequest) -> Any: ...


@dataclass(frozen=True)
class Gap:
    """One thing the source uses that the target cannot supply."""

    kind: str  # engine | setting | package | tool | quick_agent
    name: str
    detail: str

    def as_detail(self) -> dict[str, str]:
        return {"kind": self.kind, "name": self.name, "detail": self.detail}


def newest_engine(
    descriptors: Sequence[EngineDescriptor], engine_id: str
) -> EngineDescriptor | None:
    """The newest version of ``engine_id`` in a generation's descriptors, or ``None``. Versions
    that do not order numerically are compared as text, after every numeric one."""
    found = [d for d in list_engines_in(descriptors) if d.engine_id == engine_id]
    if not found:
        return None

    def key(d: EngineDescriptor) -> tuple[int, tuple[int, ...], str]:
        numeric = _numeric_version(d.version)
        return (1, numeric, d.version) if numeric is not None else (0, (), d.version)

    return max(found, key=key)


def engine_gaps(
    descriptor: EngineDescriptor,
    settings: AgentEngineSettings,
    models: Sequence[tuple[str, Any, Any]],
    *,
    memory_conversation: bool,
    memory_notes: bool,
    summary_only: bool,
) -> list[Gap]:
    """Publish's engine checks against ``descriptor``, collected rather than raised: each setting
    it does not support, once, and each model whose provider it does not speak."""
    gaps: dict[tuple[str, str], Gap] = {}
    for model_name, info, protocol in models:
        try:
            validate_settings(descriptor, settings, info, protocol=protocol)
        except ApiError as exc:
            details = dict(exc.details or {})
            if exc.code == "engine.setting_unsupported":
                for name in details.get("settings") or []:
                    gaps[("setting", name)] = Gap(
                        "setting",
                        name,
                        f"{descriptor.engine_id} {descriptor.version} does not support it",
                    )
            elif exc.code == "engine.provider_unsupported":
                gaps[("engine", model_name)] = Gap(
                    "engine",
                    descriptor.engine_id,
                    f"{descriptor.engine_id} {descriptor.version} cannot call model {model_name}",
                )
            else:
                raise
    supported = descriptor.supported_settings
    if memory_conversation and (summary_only or CONVERSATION_SETTING not in supported):
        gaps[("setting", CONVERSATION_SETTING)] = Gap(
            "setting",
            CONVERSATION_SETTING,
            f"{descriptor.engine_id} {descriptor.version} does not support it",
        )
    if memory_notes and NOTES_SETTING not in supported:
        gaps[("setting", NOTES_SETTING)] = Gap(
            "setting",
            NOTES_SETTING,
            f"{descriptor.engine_id} {descriptor.version} does not support it",
        )
    return list(gaps.values())


#: Manifest keys a newer schema version may change and still serve an old pin's calls: the two
#: schemas are compared on their own terms below, and the rest only describe the tool.
_FREE_KEYS = frozenset(
    {"input_schema", "output_schema", "schema_version", "description", "keywords"}
)


def compatible_tool(old: dict[str, Any], new: dict[str, Any]) -> bool:
    """Whether a caller of ``old`` is served by ``new`` unchanged (oaf-api#205): the same input
    schema, everything about what the tool does the same (its ``effect``, connection, idempotency
    and reconcile keys), and every output field ``old`` gave still there, the same. ``new`` may
    add output fields and require more of them; anything else in the output schema must not move.

    An added output field is safe even where ``old`` closes its object: once re-pinned, the
    version runs the newer tool and its output is checked against the newer schema, never the
    older one, and what reads it (the model, a workflow step) reads fields by name."""
    if {k: v for k, v in old.items() if k not in _FREE_KEYS} != {
        k: v for k, v in new.items() if k not in _FREE_KEYS
    }:
        return False
    if old.get("input_schema") != new.get("input_schema"):
        return False
    before = old.get("output_schema") or {}
    after = new.get("output_schema") or {}
    if before == after:
        return True
    if not isinstance(before, dict) or not isinstance(after, dict):
        return False
    rest = ("properties", "required")
    if {k: v for k, v in before.items() if k not in rest} != {
        k: v for k, v in after.items() if k not in rest
    }:
        return False
    old_fields = before.get("properties") or {}
    new_fields = after.get("properties") or {}
    if not isinstance(old_fields, dict) or not isinstance(new_fields, dict):
        return False
    if any(new_fields.get(name) != field for name, field in old_fields.items()):
        return False
    return set(before.get("required") or ()) <= set(after.get("required") or ())


async def _moved_on(
    ctx: TenantContext,
    generations: MigrationGenerations,
    pin: ToolPin,
    copy: PlatformPackage,
    target_tools: dict[tuple[str, int], dict[str, Any]],
) -> tuple[int | None, str]:
    """The newer schema version of ``pin``'s tool the target copy serves it with, or ``None`` and
    the gap's words. Newest first; a version is taken only when the copy the pin was published
    with is still stored to compare against, and the two are ``compatible_tool``."""
    name = pin.tool_id
    newer = sorted(
        (v for (tool, v) in target_tools if tool == name and v > pin.schema_version), reverse=True
    )
    if not newer:
        return None, f"{pin.package} {copy.version} has no schema version {pin.schema_version}"
    publisher, _, package_name = (pin.package or "").partition("/")
    if pin.package_version is None or pin.identity_digest is None:
        return None, (
            f"{pin.package} {copy.version} has {name} at schema version {newer[0]}, and this "
            "version's pin does not say which copy it was published with"
        )
    source = await generations.package_tool_schemas(
        ctx,
        PlatformPackage(
            publisher=publisher,
            name=package_name,
            version=pin.package_version,
            identity_digest=pin.identity_digest,
        ),
    )
    old = source.get((name, pin.schema_version))
    if old is None:
        return None, (
            f"{pin.package} {copy.version} has {name} at schema version {newer[0]}, and the copy "
            f"this version was published with ({pin.package_version}) is not stored to compare"
        )
    for version in newer:
        if compatible_tool(old, target_tools[(name, version)]):
            return version, ""
    return None, (
        f"{pin.package} {copy.version} has {name} at schema version {newer[0]}, which changed "
        f"what it takes or what it gives back since schema version {pin.schema_version}"
    )


async def repin_platform_tools(
    ctx: TenantContext,
    generations: MigrationGenerations,
    target: ReleaseGeneration,
    pins: Sequence[ToolPin],
) -> tuple[list[ToolPin], list[Gap]]:
    """Each ``oaf`` pin re-pinned to the target's copy of its package; every other pin as it is.
    A tool the target's copy no longer declares at the pinned schema version moves to a newer one
    when that one serves the same calls (``compatible_tool``, oaf-api#205). A package the target
    does not list, or a tool with no such version, is a gap."""
    copies = {
        f"{p.publisher}/{p.name}": p
        for p in target.platform_packages
        if p.publisher == PLATFORM_PUBLISHER
    }
    declared: dict[str, dict[tuple[str, int], dict[str, Any]]] = {}
    out: list[ToolPin] = []
    gaps: list[Gap] = []
    missing_packages: set[str] = set()
    for pin in pins:
        if pin.package is None or not pin.package.startswith(f"{PLATFORM_PUBLISHER}/"):
            out.append(pin)
            continue
        copy = copies.get(pin.package)
        if copy is None:
            if pin.package not in missing_packages:
                missing_packages.add(pin.package)
                gaps.append(Gap("package", pin.package, "the release lists no copy of it"))
            out.append(pin)
            continue
        if pin.package not in declared:
            declared[pin.package] = await generations.package_tool_schemas(ctx, copy)
        schema_version = pin.schema_version
        if (pin.tool_id, schema_version) not in declared[pin.package]:
            moved, why = await _moved_on(ctx, generations, pin, copy, declared[pin.package])
            if moved is None:
                gaps.append(Gap("tool", pin.tool_id, why))
            else:
                schema_version = moved
        out.append(
            pin.model_copy(
                update={
                    "package_version": copy.version,
                    "identity_digest": copy.identity_digest,
                    "schema_version": schema_version,
                }
            )
        )
    return out, gaps


class AgentMigrations:
    """``migrateAgentGeneration`` over M6's own store, M5's generations and M9's test runs."""

    def __init__(
        self,
        agents: PostgresAgents,
        generations: MigrationGenerations,
        runs: TestRuns | None = None,
    ) -> None:
        self._agents = agents
        self._engine = agents._engine
        self._generations = generations
        self._runs = runs

    def use_runs(self, runs: TestRuns) -> None:
        """Bind M9 after construction, as ``PostgresAgentTests`` is bound."""
        self._runs = runs

    # --- the operation ---------------------------------------------------------------------------

    async def migrate(
        self,
        ctx: TenantContext,
        agent_id: str,
        version: int,
        if_match: int | None,
        *,
        target_generation: str | None = None,
        override_reason: str | None = None,
    ) -> tuple[AgentVersion, Agent]:
        """The new version and the agent after the move: its new draft revision and its robot
        are the ETag ``migrateAgentGeneration`` answers."""
        agents = self._agents
        agents._admit("migrate_agent_generation", ctx)
        await agents._authorizer.authorize(ctx, PUBLISH, _target(agent_id))

        # 1. the agent and the source version. Any published version may be the source, not only
        #    the live one: M06 *Amendments (2026-12-10, OpenAgenticFramework#35)* point 1 makes
        #    "a new version from a published one" (``/versions/{version}/migrate``), and the new
        #    version "becomes the agent's current published version exactly as a publish makes
        #    one". Moving an older version forward is how a person keeps a rolled-back version on
        #    a newer release.
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await agents._load(conn, agent_id)
            agents._fresh(row, if_match)
            await agents._not_held_by_another(conn, ctx, row.id)
            source = (
                await conn.execute(
                    text(
                        "SELECT definition, release_generation, content_hash "
                        f"FROM {SCHEMA}.agent_versions "
                        "WHERE agent_id = :a AND version = :v"
                    ),
                    {"a": row.id, "v": version},
                )
            ).first()
            tests = (
                await conn.execute(
                    text(
                        f"SELECT id, test_case FROM {SCHEMA}.agent_tests WHERE agent_id = :a "
                        "ORDER BY created_at, id"
                    ),
                    {"a": row.id},
                )
            ).all()
        if source is None:
            raise ApiError("agent.version_not_found", status=404)
        frozen = FrozenAgent.model_validate(source.definition)
        agent_ref = from_uuid(row.id, "agt")

        # 2. the target, with nothing held.
        target = await self._target(ctx, source.release_generation, target_generation)
        base = {
            "agent_id": agent_ref,
            "source_version": version,
            "source_generation": source.release_generation,
            "target_generation": target.generation,
        }

        # 3. every gap, before any answer.
        candidate, gaps = await self._candidate(ctx, frozen, target)
        if gaps:
            missing = [g.as_detail() for g in gaps]
            await self._audit(ctx, AUDIT_REFUSED, agent_ref, {**base, "missing": missing})
            raise ApiError("agent.migration_refused", status=409, details={"missing": missing})

        # 4. the tests, against the candidate.
        overridden: list[str] = []
        if tests:
            failing = await self._tests_on_candidate(ctx, row, version, candidate, tests)
            # An override waives tests that ran and failed, never tests that have not finished.
            unfinished = bool(failing.get("tests_started") or failing.get("tests_pending"))
            if failing and (override_reason is None or unfinished):
                raise ApiError("agent.tests_failed", status=409, details=failing)
            overridden = list(failing.get("failing_tests", [])) if failing else []

        # 5. the version, under publish's lock and If-Match.
        new_version, _, created_at, before, after = await self._write(
            ctx,
            agent_id,
            if_match,
            candidate,
            target.generation,
            source.content_hash,
            overridden=bool(overridden),
        )
        if overridden:
            await agents._record(
                ctx,
                "agents.tests.overridden",
                agent_ref,
                None,
                {"reason": override_reason, "failing_tests": overridden, "version": new_version},
            )
        await self._audit(ctx, AUDIT_MIGRATED, agent_ref, {**base, "version": new_version})
        await agents._record(ctx, "agents.version.published", agent_ref, before, after)
        await agents._follow_live(ctx, agent_ref)
        answer = AgentVersion(
            agent_id=agent_ref,
            version=new_version,
            definition=candidate,
            created_by=ctx.actor.id,
            created_at=created_at,
        )
        return answer, after

    # --- the parts -------------------------------------------------------------------------------

    async def _target(
        self, ctx: TenantContext, source_generation: str | None, named: str | None
    ) -> ReleaseGeneration:
        """The named generation, or the current one; it must be stored, not being collected,
        and newer than the source's (by ``recorded_at``). Otherwise ``request.validation`` on
        ``target_generation``."""
        refused = ApiError("request.validation", status=400, details={"field": "target_generation"})
        if source_generation is None:
            # Only between #34's column and its backfill; get_frozen refuses such a row as well.
            logger.error("migrateAgentGeneration refused: the source version has no generation")
            raise ApiError("platform.internal", status=500)
        source = await self._generations.get_release_generation(ctx, source_generation)
        if named is None:
            target = await self._generations.current_release_generation(ctx)
        else:
            try:
                target = await self._generations.get_release_generation(ctx, named)
            except ApiError as exc:
                if exc.code == "platform.internal":
                    raise refused from None
                raise
        if target.generation == source.generation or target.recorded_at <= source.recorded_at:
            raise refused
        async with scoped_transaction(self._engine, ctx) as conn:
            await check_generation_storable(conn, target.generation)
        return target

    async def _candidate(
        self, ctx: TenantContext, frozen: FrozenAgent, target: ReleaseGeneration
    ) -> tuple[FrozenAgent, list[Gap]]:
        """The source re-frozen against ``target``, and every gap found doing it."""
        gaps: list[Gap] = []
        descriptor = newest_engine(target.engine_descriptors, frozen.engine_id)
        engine_version = frozen.engine_version
        if descriptor is None:
            gaps.append(Gap("engine", frozen.engine_id, "the release has no version of it"))
        else:
            engine_version = descriptor.version
            outside = _as_person(ctx)
            asked = dict(frozen.engine_settings.__pydantic_extra__ or {})
            if frozen.model.reasoning_strategy is not None:
                asked[REASONING_SETTING] = frozen.model.reasoning_strategy
            models: list[tuple[str, Any, Any]] = []
            for choice in (frozen.model.model, *frozen.model.fallback):
                info = await self._agents._models.get_model(
                    outside, choice.provider_id, choice.model_name
                )
                protocol = await self._agents._models.get_provider_protocol(
                    outside, choice.provider_id
                )
                models.append((choice.model_name, info, protocol))
            gaps += engine_gaps(
                descriptor,
                AgentEngineSettings.model_validate(asked),
                models,
                memory_conversation=frozen.memory.conversation,
                memory_notes=frozen.memory.notes,
                summary_only=frozen.summary_only,
            )
        pins, tool_gaps = await repin_platform_tools(
            ctx, self._generations, target, [t.pin for t in frozen.tools]
        )
        gaps += tool_gaps
        tools = tuple(
            PinnedAgentTool(
                pin=pin, approval_off=t.approval_off, safe_after_untrusted=t.safe_after_untrusted
            )
            for pin, t in zip(pins, frozen.tools, strict=True)
        )
        candidate = frozen.model_copy(
            update={
                "engine_version": engine_version,
                "tools": tools,
                "release_generation": target.generation,
            },
            deep=True,
        )
        # Validated again, so the copy is a FrozenAgent its readers will accept.
        return FrozenAgent.model_validate(candidate.model_dump(mode="json")), gaps

    async def _tests_on_candidate(
        self,
        ctx: TenantContext,
        row: Any,
        version: int,
        candidate: FrozenAgent,
        tests: Sequence[Any],
    ) -> dict[str, Any]:
        """Empty when every test passed on a snapshot of exactly ``candidate``; otherwise
        ``agent.tests_failed``'s details. With no such snapshot, one is frozen and every test is
        started on it, and the details say ``tests_started``."""
        wanted = candidate.model_dump(mode="json")
        test_ids = [from_uuid(t.id, TEST_PREFIX) for t in tests]
        async with scoped_transaction(self._engine, ctx) as conn:
            snapshots = (
                await conn.execute(
                    text(
                        f"SELECT id, definition FROM {SCHEMA}.agent_test_snapshots "
                        "WHERE agent_id = :a AND migration_source_version = :v "
                        "AND release_generation = :g ORDER BY created_at DESC, id"
                    ),
                    {"a": row.id, "v": version, "g": candidate.release_generation},
                )
            ).all()
            found = next((s for s in snapshots if s.definition == wanted), None)
            if found is not None:
                snapshot_id = from_uuid(found.id, SNAPSHOT_PREFIX)
                rows = (
                    await conn.execute(
                        text(
                            f"SELECT test_id, passed FROM {SCHEMA}.agent_test_results "
                            "WHERE snapshot_id = :s"
                        ),
                        {"s": snapshot_id},
                    )
                ).all()
                ran = {from_uuid(r.test_id, TEST_PREFIX) for r in rows}
                # A test written after the candidate was frozen never ran on it: freeze again,
                # below, and run them all.
                if all(t in ran for t in test_ids):
                    passed = {from_uuid(r.test_id, TEST_PREFIX) for r in rows if r.passed}
                    pending = any(r.passed is None for r in rows)
                    failing = [t for t in test_ids if t not in passed]
                    if not failing:
                        return {}
                    details: dict[str, Any] = {"failing_tests": failing, "snapshot_id": snapshot_id}
                    if pending:
                        details["tests_pending"] = True
                    return details
        snapshot_id = await self._start_tests(ctx, row, version, candidate, tests)
        return {"failing_tests": test_ids, "snapshot_id": snapshot_id, "tests_started": True}

    async def _start_tests(
        self,
        ctx: TenantContext,
        row: Any,
        version: int,
        candidate: FrozenAgent,
        tests: Sequence[Any],
    ) -> str:
        """Freeze the candidate as a test snapshot and start each test on it, as ``runAgentTests``
        does for a draft: the pending rows commit with the snapshot, each gets its run id when M9
        answers, a start that fails marks its row failed."""
        if self._runs is None:
            logger.error("migrateAgentGeneration refused: no M9 bound to run the agent's tests")
            raise ApiError("platform.unavailable", status=503)
        agents = self._agents
        pending: list[tuple[uuid.UUID, str, TestCase]] = []
        async with scoped_transaction(self._engine, ctx) as conn:
            await check_generation_storable(conn, str(candidate.release_generation))
            await hold_generation(conn, candidate.release_generation)
            created = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.agent_test_snapshots (tenant_id, agent_id, "
                        "draft_revision, definition, created_by, release_generation, "
                        "migration_source_version) VALUES (:t, :a, :r, :d, :by, :g, :v) "
                        "RETURNING id"
                    ),
                    {
                        "t": _ten(ctx),
                        "a": row.id,
                        "r": row.draft_revision,
                        "d": _json(candidate.model_dump(mode="json")),
                        "by": ctx.actor.id,
                        "g": candidate.release_generation,
                        "v": version,
                    },
                )
            ).one()
            snapshot_id = from_uuid(created.id, SNAPSHOT_PREFIX)
            await agents._record_pins(
                conn, ctx, SNAPSHOT_REFERRER, snapshot_id, 1, candidate.child_agents
            )
            for test in tests:
                case = TestCase.model_validate(test.test_case)
                result = (
                    await conn.execute(
                        text(
                            f"INSERT INTO {SCHEMA}.agent_test_results (tenant_id, agent_id, "
                            "test_id, draft_revision, test_case, snapshot_id) VALUES (:t, :a, "
                            ":test, :rev, CAST(:c AS jsonb), :snap) RETURNING id"
                        ),
                        {
                            "t": _ten(ctx),
                            "a": row.id,
                            "test": test.id,
                            "rev": row.draft_revision,
                            "c": _json(case.model_dump(mode="json", by_alias=True)),
                            "snap": snapshot_id,
                        },
                    )
                ).one()
                pending.append((result.id, from_uuid(test.id, TEST_PREFIX), case))
        agent_ref = from_uuid(row.id, "agt")
        for result_id, test_id, case in pending:
            try:
                run = await self._runs.start_run(
                    ctx,
                    StartRunRequest(
                        definition=DefinitionRef(
                            kind="agent", id=agent_ref, test_snapshot_id=snapshot_id
                        ),
                        input=case.input,
                        test=True,
                        idempotency_key=f"agent-migration-test:{snapshot_id}:{test_id}",
                    ),
                )
            except Exception:
                await self._fail_unstarted(ctx, snapshot_id, [r for r, _, _ in pending])
                raise
            async with scoped_transaction(self._engine, ctx) as conn:
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.agent_test_results SET run_id = :run "
                        "WHERE id = :id AND run_id IS NULL AND passed IS NULL"
                    ),
                    {"id": result_id, "run": run.id},
                )
        return snapshot_id

    async def _fail_unstarted(
        self, ctx: TenantContext, snapshot_id: str, result_ids: list[uuid.UUID]
    ) -> None:
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.agent_test_results SET passed = false, "
                    "completed_at = now() WHERE id = ANY(:ids) AND run_id IS NULL "
                    "AND passed IS NULL"
                ),
                {"ids": result_ids},
            )

    async def _write(
        self,
        ctx: TenantContext,
        agent_id: str,
        if_match: int | None,
        candidate: FrozenAgent,
        generation: str,
        content_hash: str | None,
        *,
        overridden: bool,
    ) -> tuple[int, int, Any, Any, Any]:
        """``publishAgent``'s step 3 for a definition already frozen: the lifecycle lock, the
        agent's row ``FOR UPDATE`` (children ``FOR SHARE``), ``If-Match`` again, the generation
        lock shared and the target re-checked under it, M4's provider hold, then the version, its
        child pins, and the agent moved to it. ``content_hash`` is the source version's: both
        come from the same draft."""
        agents = self._agents
        children = [c.id for c in candidate.child_agents]
        async with scoped_transaction(self._engine, ctx) as conn:
            await _hold_lifecycle(conn, agent_id)
            current = await agents._lock_agents(conn, agent_id, children, write=True)
            agents._fresh(current, if_match)
            before = _agent(current, await agents._lock_of(conn, current.id))
            await check_generation_storable(conn, generation)
            await hold_generation(conn, generation)
            if agents._pins is None:
                logger.error("migrateAgentGeneration refused: no M4 bound to hold the providers")
                raise ApiError("platform.unavailable", status=503)
            await agents._pins.hold_providers_for_pin(
                conn, _as_person(ctx), sorted(candidate.model.provider_ids)
            )
            await agents._not_held_by_another(conn, ctx, current.id)
            version = int(
                (
                    await conn.execute(
                        text(
                            "SELECT COALESCE(MAX(version), 0) + 1 FROM "
                            f"{SCHEMA}.agent_versions WHERE agent_id = :a"
                        ),
                        {"a": current.id},
                    )
                ).scalar_one()
            )
            created = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.agent_versions (tenant_id, agent_id, version, "
                        "definition, created_by, release_generation, content_hash) "
                        "VALUES (:t, :a, :v, :d, :by, :g, :h) RETURNING created_at"
                    ),
                    {
                        "t": _ten(ctx),
                        "a": current.id,
                        "v": version,
                        "d": _json(candidate.model_dump(mode="json")),
                        "by": ctx.actor.id,
                        "g": generation,
                        "h": content_hash,
                    },
                )
            ).one()
            await agents._record_pins(
                conn, ctx, "agent", from_uuid(current.id, "agt"), version, candidate.child_agents
            )
            moved = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.agents SET state = 'published', current_version = :v, "
                        "last_live_version = :v, "
                        "first_published_at = COALESCE(first_published_at, now()), "
                        f"updated_at = now(), {MARK_PENDING}, "
                        "draft_revision = draft_revision + 1 "
                        f"WHERE id = :id RETURNING {_AGENT_COLUMNS}"
                    ),
                    {"v": version, "id": current.id},
                )
            ).one()
            after = _agent(moved, await agents._lock_of(conn, moved.id))
            await agents._emit(
                conn,
                ctx,
                EVENT_PUBLISHED,
                {"agent_id": after.id, "version": version, "tests_overridden": overridden},
            )
        return version, after.revision, created.created_at, before, after

    async def _audit(
        self, ctx: TenantContext, action: str, agent_id: str, details: dict[str, Any]
    ) -> None:
        await self._agents._audit.record_audit(
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind="agent",
                target_id=agent_id,
                before=None,
                after=details,
                at=self._agents.now(),
                request_id=ctx.request_id,
            ),
        )
