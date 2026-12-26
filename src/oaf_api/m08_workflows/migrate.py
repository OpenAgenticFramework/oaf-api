# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``migrateWorkflowGeneration`` (contract M08 *Amendments (2026-12-10,
OpenAgenticFramework#35)*, ruling U6-12): M06's ``migrateAgentGeneration`` for a frozen graph.

**What moves.** Each quick agent's minimal engine becomes the target generation's newest minimal
version (``quick_agent_engines``, P4S-39) and is checked against it; each ``oaf`` tool pin is
re-pinned to the target's copy. Pinned agent versions, sub-workflow versions and the error
workflow stay as they are: each keeps its own generation and is moved by its own owner.

**The refusal** is ``workflow.migration_refused`` naming every gap, with the extra kind
``quick_agent`` (``name`` the node id) when a quick agent's settings fail the new minimal engine.

**Tests run against the migrated graph**, as for an agent: a candidate test snapshot (frozen
against the target, marked with the source version) on the first call, its outcomes read on a
later one (``tests_pending`` while any is still running; a test written since means a new
candidate). ``override_failing_tests`` waives tests that ran and failed, never unfinished ones.
Only outcome rows are written for it, never a ``workflow_test_runs`` row, so the draft's
latest-test gate never sees it, and ``failing_tests`` and the quick-engine reuse skip candidates.

Same target rule, same lock and ``If-Match`` as ``publishWorkflow``, same callers and permission,
never automatic, audited (``workflow.generation_migrated`` and
``workflow.generation_migration_refused``).
"""

import logging
import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import ReleaseGeneration
from oaf_kernel.contracts.m06_agents import Referrer as AgentReferrer
from oaf_kernel.contracts.m08_workflows import FrozenWorkflow, Referrer
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, StartRunRequest
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.testformat import TestCase
from sqlalchemy import text

from oaf_api.m05_tools.generation_collection import check_generation_storable
from oaf_api.m05_tools.release_generations import hold_generation
from oaf_api.m06_agents.migrate import (
    Gap,
    MigrationGenerations,
    TestRuns,
    newest_engine,
    repin_platform_tools,
)
from oaf_api.m08_workflows.publish import (
    check_quick_agent,
    hold_lifecycle,
    pinned_effect_refs,
    unavailable,
)
from oaf_api.m08_workflows.service import (
    _COLUMNS,
    EVENT_PUBLISHED,
    PUBLISH,
    SCHEMA,
    SNAPSHOT_PREFIX,
    TEST_PREFIX,
    PostgresWorkflows,
    _as_person,
    _json,
    _ten,
)
from oaf_api.m08_workflows.trio import trio_of
from oaf_api.m08_workflows.types import WorkflowVersion
from oaf_api.trigger_repair import MARK_PENDING

__all__ = ["WorkflowMigrations"]

logger = logging.getLogger(__name__)

AUDIT_MIGRATED = "workflow.generation_migrated"
AUDIT_REFUSED = "workflow.generation_migration_refused"
QUICK_KIND = "agent.quick"
MINIMAL = "minimal"


class WorkflowMigrations:
    """``migrateWorkflowGeneration`` over M8's store, M5's generations and M9's test runs."""

    def __init__(
        self,
        workflows: PostgresWorkflows,
        generations: MigrationGenerations,
        runs: TestRuns | None = None,
    ) -> None:
        self._workflows = workflows
        self._engine = workflows._engine
        self._generations = generations
        self._runs = runs

    def use_runs(self, runs: TestRuns) -> None:
        self._runs = runs

    async def migrate(
        self,
        ctx: TenantContext,
        workflow_id: str,
        version: int,
        if_match: int | None,
        *,
        target_generation: str | None = None,
        override_reason: str | None = None,
    ) -> WorkflowVersion:
        """The new version."""
        flows = self._workflows
        flows._admit("migrate_workflow_generation", ctx)
        await flows._authorized(ctx, PUBLISH, workflow_id)

        # 1. the workflow, the source version, its tests. Any published version may be the
        #    source, not only the live one: M08 *Amendments (2026-12-10, OpenAgenticFramework#35)*
        #    point 1 is "M06's operation for a frozen graph", and M06 point 1 makes "a new version
        #    from a published one" that "becomes the ... current published version exactly as a
        #    publish makes one".
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await flows._load(conn, workflow_id)
            flows._fresh(row, if_match)
            await flows._not_held_by_another(conn, ctx, row.id)
            source = (
                await conn.execute(
                    text(
                        f"SELECT frozen, release_generation FROM {SCHEMA}.workflow_versions "
                        "WHERE workflow_id = :w AND version = :v"
                    ),
                    {"w": row.id, "v": version},
                )
            ).first()
            tests = (
                await conn.execute(
                    text(
                        f"SELECT id, test_case, node_id FROM {SCHEMA}.workflow_tests "
                        "WHERE workflow_id = :w ORDER BY created_at, id"
                    ),
                    {"w": row.id},
                )
            ).all()
        if source is None:
            raise ApiError("workflow.version_not_found", status=404)
        frozen = FrozenWorkflow.model_validate(source.frozen)
        public_id = from_uuid(row.id, "wf")

        # 2. the target, with nothing held.
        target = await self._target(ctx, source.release_generation, target_generation)
        base = {
            "workflow_id": public_id,
            "source_version": version,
            "source_generation": source.release_generation,
            "target_generation": target.generation,
        }

        # 3. every gap, before any answer.
        candidate, gaps = await self._candidate(ctx, frozen, target)
        if gaps:
            missing = [g.as_detail() for g in gaps]
            await self._audit(ctx, AUDIT_REFUSED, public_id, {**base, "missing": missing})
            raise ApiError("workflow.migration_refused", status=409, details={"missing": missing})

        # 4. the tests, against the candidate.
        overridden: list[str] = []
        if tests:
            failing = await self._tests_on_candidate(ctx, row, version, candidate, tests)
            # An override waives tests that ran and failed, never tests that have not finished.
            unfinished = bool(failing.get("tests_started") or failing.get("tests_pending"))
            if failing and (override_reason is None or unfinished):
                raise ApiError("workflow.tests_failed", status=409, details=failing)
            overridden = list(failing.get("failing_tests", [])) if failing else []

        # 5. the version, under publish's lock and If-Match; its trio with the effects of the
        #    tools the candidate pins, read now with nothing held, as publish reads them.
        (effects,) = await flows._tool_effects(
            ctx, [pinned_effect_refs(candidate.nodes, candidate.tool_pins)]
        )
        made, before, after = await self._write(
            ctx,
            workflow_id,
            if_match,
            candidate,
            target.generation,
            override_reason=override_reason if overridden else None,
            effects=effects,
        )
        if overridden:
            await flows._record(
                ctx,
                "workflows.tests.overridden",
                public_id,
                None,
                {
                    "reason": override_reason,
                    "failing_tests": overridden,
                    "checks": ["saved_tests"],
                    "version": made.version,
                },
            )
        await self._audit(ctx, AUDIT_MIGRATED, public_id, {**base, "version": made.version})
        await flows._record(ctx, "workflows.version.published", public_id, before, after)
        await flows._switch_live(ctx, public_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            await flows._emit(
                conn,
                ctx,
                EVENT_PUBLISHED,
                {
                    "workflow_id": public_id,
                    "version": made.version,
                    "tests_overridden": bool(overridden),
                },
            )
        return made

    # --- the parts -------------------------------------------------------------------------------

    async def _target(
        self, ctx: TenantContext, source_generation: str | None, named: str | None
    ) -> ReleaseGeneration:
        refused = ApiError("request.validation", status=400, details={"field": "target_generation"})
        if source_generation is None:
            logger.error("migrateWorkflowGeneration refused: the source version has no generation")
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
        self, ctx: TenantContext, frozen: FrozenWorkflow, target: ReleaseGeneration
    ) -> tuple[FrozenWorkflow, list[Gap]]:
        """The source graph re-frozen against ``target`` (version and snapshot id left as the
        source's; the writer sets them), and every gap found doing it."""
        gaps: list[Gap] = []
        quick_nodes = [n for n in frozen.nodes if n.kind.slug == QUICK_KIND]
        engines = dict(frozen.quick_agent_engines)
        if quick_nodes:
            minimal = newest_engine(target.engine_descriptors, MINIMAL)
            models = self._workflows._models
            if models is None:
                raise unavailable("M4 (models)")
            for node in quick_nodes:
                if minimal is None:
                    gaps.append(Gap("quick_agent", node.id, "the release has no minimal engine"))
                    continue
                try:
                    await check_quick_agent(_as_person(ctx), node, models, minimal)
                except ApiError as exc:
                    if exc.code != "workflow.quick_agent_invalid":
                        raise
                    details = dict(exc.details or {})
                    gaps.append(
                        Gap(
                            "quick_agent",
                            node.id,
                            f"{details.get('setting', 'quick_agent')}: "
                            f"{details.get('reason', 'invalid')} on minimal {minimal.version}",
                        )
                    )
                    continue
                engines[node.id] = minimal.version
        nodes = sorted(frozen.tool_pins)
        pins, tool_gaps = await repin_platform_tools(
            ctx, self._generations, target, [frozen.tool_pins[n] for n in nodes]
        )
        gaps += tool_gaps
        candidate = frozen.model_copy(
            update={
                "quick_agent_engines": engines,
                "tool_pins": dict(zip(nodes, pins, strict=True)),
                "release_generation": target.generation,
            },
            deep=True,
        )
        return FrozenWorkflow.model_validate(candidate.model_dump(mode="json")), gaps

    @staticmethod
    def _comparable(frozen: FrozenWorkflow) -> dict[str, Any]:
        """The candidate as stored, without the two fields a version and a snapshot differ in."""
        dumped = frozen.model_dump(mode="json")
        dumped.pop("version", None)
        dumped.pop("test_snapshot_id", None)
        return dumped

    async def _tests_on_candidate(
        self,
        ctx: TenantContext,
        row: Any,
        version: int,
        candidate: FrozenWorkflow,
        tests: Sequence[Any],
    ) -> dict[str, Any]:
        wanted = self._comparable(candidate)
        test_ids = [from_uuid(t.id, TEST_PREFIX) for t in tests]
        async with scoped_transaction(self._engine, ctx) as conn:
            snapshots = (
                await conn.execute(
                    text(
                        f"SELECT id, frozen FROM {SCHEMA}.workflow_test_snapshots "
                        "WHERE workflow_id = :w AND migration_source_version = :v "
                        "AND release_generation = :g ORDER BY created_at DESC, id DESC"
                    ),
                    {"w": row.id, "v": version, "g": candidate.release_generation},
                )
            ).all()
            found = next(
                (
                    s
                    for s in snapshots
                    if self._comparable(FrozenWorkflow.model_validate(s.frozen)) == wanted
                ),
                None,
            )
            if found is not None:
                snapshot_id = from_uuid(found.id, SNAPSHOT_PREFIX)
                rows = (
                    await conn.execute(
                        text(
                            f"SELECT test_id, passed FROM {SCHEMA}.workflow_test_results "
                            "WHERE test_snapshot_id = :s"
                        ),
                        {"s": found.id},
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
        candidate: FrozenWorkflow,
        tests: Sequence[Any],
    ) -> str:
        """Freeze the candidate as a test snapshot and start each test on it (the pending rows
        commit with the snapshot; a start that fails drops the rows not started)."""
        if self._runs is None:
            raise unavailable("M9 (test runs)")
        snapshot_id = new_id(SNAPSHOT_PREFIX)
        frozen = candidate.model_copy(update={"version": None, "test_snapshot_id": snapshot_id})
        frozen = FrozenWorkflow.model_validate(frozen.model_dump(mode="json"))
        pending: list[tuple[uuid.UUID, str, Any]] = []
        async with scoped_transaction(self._engine, ctx) as conn:
            await check_generation_storable(conn, str(candidate.release_generation))
            await hold_generation(conn, candidate.release_generation)
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.workflow_test_snapshots (id, tenant_id, workflow_id, "
                    "draft_revision, frozen, created_by, release_generation, "
                    "migration_source_version) "
                    "VALUES (:id, :t, :w, :r, CAST(:f AS jsonb), :by, :g, :v)"
                ),
                {
                    "id": to_uuid(snapshot_id, SNAPSHOT_PREFIX),
                    "t": _ten(ctx),
                    "w": row.id,
                    "r": row.draft_revision,
                    "f": _json(frozen.model_dump(mode="json")),
                    "by": ctx.actor.id,
                    "g": candidate.release_generation,
                    "v": version,
                },
            )
            for test in tests:
                case = TestCase.model_validate(test.test_case)
                result = (
                    await conn.execute(
                        text(
                            f"INSERT INTO {SCHEMA}.workflow_test_results (tenant_id, "
                            "workflow_id, test_id, test_snapshot_id, draft_revision, test_case, "
                            "node_id) VALUES (:t, :w, :test, :snap, :rev, CAST(:c AS jsonb), "
                            ":node) RETURNING id"
                        ),
                        {
                            "t": _ten(ctx),
                            "w": row.id,
                            "test": test.id,
                            "snap": to_uuid(snapshot_id, SNAPSHOT_PREFIX),
                            "rev": row.draft_revision,
                            "c": _json(case.model_dump(mode="json", by_alias=True)),
                            "node": test.node_id,
                        },
                    )
                ).one()
                pending.append((result.id, from_uuid(test.id, TEST_PREFIX), case.input))
        public_id = from_uuid(row.id, "wf")
        for result_id, test_id, test_input in pending:
            try:
                run = await self._runs.start_run(
                    ctx,
                    StartRunRequest(
                        definition=DefinitionRef(
                            kind="workflow",
                            id=public_id,
                            version=None,
                            test_snapshot_id=snapshot_id,
                        ),
                        input=test_input,
                        test=True,
                        idempotency_key=f"workflow-migration-test:{snapshot_id}:{test_id}",
                    ),
                )
            except Exception:
                async with scoped_transaction(self._engine, ctx) as conn:
                    await conn.execute(
                        text(
                            f"DELETE FROM {SCHEMA}.workflow_test_results "
                            "WHERE id = ANY(:ids) AND run_id IS NULL"
                        ),
                        {"ids": [r for r, _, _ in pending]},
                    )
                raise
            async with scoped_transaction(self._engine, ctx) as conn:
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.workflow_test_results SET run_id = :run "
                        "WHERE id = :id AND run_id IS NULL"
                    ),
                    {"id": result_id, "run": run.id},
                )
        return snapshot_id

    async def _write(
        self,
        ctx: TenantContext,
        workflow_id: str,
        if_match: int | None,
        candidate: FrozenWorkflow,
        generation: str,
        *,
        override_reason: str | None,
        effects: Mapping[str, str],
    ) -> tuple[WorkflowVersion, Any, Any]:
        """``publishWorkflow``'s step 11 for a graph already frozen: the lifecycle lock, the row
        ``FOR UPDATE`` (children ``FOR SHARE``), ``If-Match`` again, the generation lock shared
        and the target re-checked under it, then the version, its references, and the workflow
        moved to it."""
        flows = self._workflows
        children = [r.workflow_id for r in candidate.workflow_pins.values()]
        if candidate.error_workflow is not None:
            children.append(candidate.error_workflow.workflow_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            await hold_lifecycle(conn, workflow_id)
            current = await flows._lock_rows(conn, workflow_id, children)
            flows._fresh(current, if_match)
            before = flows._workflow(current, await flows._lock_of(conn, current.id))
            await check_generation_storable(conn, generation)
            await hold_generation(conn, generation)
            await flows._not_held_by_another(conn, ctx, current.id)
            version = int(
                (
                    await conn.execute(
                        text(
                            "SELECT COALESCE(MAX(version), 0) + 1 FROM "
                            f"{SCHEMA}.workflow_versions WHERE workflow_id = :w"
                        ),
                        {"w": current.id},
                    )
                ).scalar_one()
            )
            public_id = from_uuid(current.id, "wf")
            frozen = FrozenWorkflow.model_validate(
                candidate.model_copy(
                    update={"version": version, "test_snapshot_id": None}
                ).model_dump(mode="json")
            )
            created = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.workflow_versions (tenant_id, workflow_id, "
                        "version, frozen, tests_overridden, published_by, content_hash, "
                        "override_reason, release_generation, trio) "
                        "VALUES (:t, :w, :v, CAST(:f AS jsonb), :o, :by, :h, :reason, :g, "
                        "CAST(:trio AS jsonb)) RETURNING published_at"
                    ),
                    {
                        # The version's trio, from the graph it freezes and its tools' effects
                        # (m08_workflows.trio).
                        "trio": _json(
                            trio_of(frozen.nodes, frozen.edges, effects).model_dump(mode="json")
                        ),
                        "t": _ten(ctx),
                        "w": current.id,
                        "v": version,
                        "f": _json(frozen.model_dump(mode="json")),
                        "o": override_reason is not None,
                        "by": ctx.actor.id,
                        "h": frozen.content_hash,
                        "reason": override_reason,
                        "g": generation,
                    },
                )
            ).one()
            pinned = [
                *frozen.workflow_pins.values(),
                *([frozen.error_workflow] if frozen.error_workflow else []),
            ]
            await flows._record_references(
                conn, ctx, Referrer(kind="workflow", id=public_id, version=version), pinned
            )
            if frozen.agent_pins:
                if flows._agents is None:
                    raise unavailable("M6 (agent references)")
                await flows._agents.add_references_in(
                    conn,
                    ctx,
                    AgentReferrer(kind="workflow", id=public_id, version=version),
                    sorted(set(frozen.agent_pins.values()), key=lambda r: (r.id, r.version)),
                )
            moved = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.workflows SET state = 'published', "
                        "current_version = :v, last_live_version = :v, "
                        "first_published_at = COALESCE(first_published_at, now()), "
                        f"updated_at = now(), {MARK_PENDING}, "
                        f"draft_revision = draft_revision + 1 WHERE id = :id RETURNING {_COLUMNS}"
                    ),
                    {"v": version, "id": current.id},
                )
            ).one()
            after = flows._workflow(moved, await flows._lock_of(conn, moved.id))
        made = WorkflowVersion(
            workflow_id=public_id,
            version=version,
            frozen=frozen,
            published_by=ctx.actor.id,
            published_at=created.published_at,
            tests_overridden=override_reason is not None,
            override_reason=override_reason,
        )
        return made, before, after

    async def _audit(
        self, ctx: TenantContext, action: str, workflow_id: str, details: dict[str, Any]
    ) -> None:
        await self._workflows._audit.record_audit(
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind="workflow",
                target_id=workflow_id,
                before=None,
                after=details,
                at=self._workflows.now(),
                request_id=ctx.request_id,
            ),
        )
