# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's agent tests (contract M06 section 3 *Tests*, design 6.8; oaf-api#51, phase 3 Task 7b).

A test is a saved input plus assertions in the kernel's shared format (``oaf_kernel.testformat``,
P3S-20). **Writing a test is a draft write**: the agent must be a draft, the caller must hold its
edit lock, and every test change moves ``draft_revision``, so an outcome recorded against an older
revision no longer counts for publish.

**A test run** goes through M9: ``runAgentTests`` freezes the draft once (``freeze_draft_for_test``)
and starts one test run per test on that snapshot (``M09.start_run`` with ``test=True``), and
writes each run's **pending** row in ``agent_test_results`` -- the run id, the draft revision, the
snapshot, and the test case **as it was run**. ``startAgentTestRun`` starts one ad-hoc test run on
a snapshot frozen now and records no test outcome. The outcome is the ``run.run.*`` event job's
(``events.py``): it reads the pending row, evaluates the run's output against the case that row
carries, and records pass or fail once.

**A reviewer-agent assertion** names the reviewer agent's version **published when the test is
written or edited** (P3S-11): the version a request names is replaced by the reviewer's current
published one, and a reviewer that is not published, or that the caller cannot read, is
``agent_test.invalid_assertion``. So a test gives the same verdict tomorrow.

**Publish's check** is ``failing_tests`` here: every test of the agent must have a passing outcome
recorded against the draft revision being published.
"""

import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m09_orchestrator import (
    DefinitionRef,
    Run,
    StartRunRequest,
)
from oaf_kernel.db import scoped_transaction
from oaf_kernel.definitions import DefinitionVersionRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.pagination import Page, PageParams, encode_cursor
from oaf_kernel.testformat import (
    AssertionResult,
    ExactFields,
    ReviewerJudges,
    TestCase,
    validate_assertion,
)
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m06_agents.service import (
    EDIT,
    READ,
    SCHEMA,
    SNAPSHOT_REFERRER,
    TEST,
    TEST_PREFIX,
    PostgresAgents,
    _json,
    _keyset,
    _target,
    _ten,
    failing_tests,
)
from oaf_api.m06_agents.types import (
    AgentTest,
    AgentTestResult,
    AgentTestResultStatus,
    CreateAgentTestFromRunRequest,
    CreateAgentTestRequest,
    RunAgentTestsRequest,
    StartAgentTestRunRequest,
    TestRun,
    TestRunEntry,
    UpdateAgentTestRequest,
)

__all__ = ["TEST_PREFIX", "RESULT_PREFIX", "PostgresAgentTests", "AgentTestRuns", "failing_tests"]

#: Ids at the boundary (rules 7); ``atst_`` is the service's.
RESULT_PREFIX = "atr"

_PUBLIC = frozenset({"session", "api_key"})
#: ``startAgentTestRun`` also admits the meta assistant's run, after a confirmation (section 3).
_ASSISTED = frozenset({"session", "api_key", "run"})
_COLUMNS = "id, agent_id, name, test_case, created_by, created_at, updated_at"
_RESULT_COLUMNS = (
    "id, agent_id, test_id, run_id, draft_revision, version, snapshot_id, passed, details, "
    "created_at, completed_at"
)


class AgentTestRuns(Protocol):
    """M9's two operations a test uses, over oaf-orchestrator's internal listener under the
    caller's credential."""

    async def start_run(self, ctx: TenantContext, request: StartRunRequest) -> Run: ...

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run: ...


def _not_found() -> ApiError:
    return ApiError("agent_test.not_found", status=404)


def _invalid() -> ApiError:
    return ApiError("agent_test.invalid_assertion", status=400)


def _test_uuid(test_id: str) -> uuid.UUID:
    try:
        return to_uuid(test_id, TEST_PREFIX)
    except ApiError:
        raise _not_found() from None


def _test(row: Any) -> AgentTest:
    case = TestCase.model_validate(row.test_case)
    return AgentTest(
        id=from_uuid(row.id, TEST_PREFIX),
        agent_id=from_uuid(row.agent_id, "agt"),
        name=row.name,
        input=case.input,
        assertions=list(case.assertions),
        created_by=row.created_by,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _result(row: Any) -> AgentTestResult:
    status: AgentTestResultStatus = (
        "pending" if row.passed is None else "passed" if row.passed else "failed"
    )
    return AgentTestResult(
        id=from_uuid(row.id, RESULT_PREFIX),
        agent_id=from_uuid(row.agent_id, "agt"),
        test_id=from_uuid(row.test_id, TEST_PREFIX),
        run_id=row.run_id,
        draft_revision=row.draft_revision,
        version=row.version,
        snapshot_id=row.snapshot_id,
        status=status,
        details=[AssertionResult.model_validate(d) for d in row.details or []],
        created_at=row.created_at,
        completed_at=row.completed_at,
    )


class PostgresAgentTests:
    """``listAgentTests``, ``createAgentTest``, ``createAgentTestFromRun``, ``updateAgentTest``,
    ``deleteAgentTest``, ``runAgentTests``, ``listAgentTestResults`` and ``startAgentTestRun``."""

    def __init__(
        self,
        engine: AsyncEngine,
        agents: PostgresAgents,
        *,
        runs: AgentTestRuns | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """``runs`` is M9 (oaf-orchestrator's internal listener); unbound, every operation that
        needs a run answers ``platform.unavailable``."""
        self._engine = engine
        self._agents = agents
        self._runs = runs
        self._clock = clock or (lambda: datetime.now(UTC))

    def use_runs(self, runs: AgentTestRuns) -> None:
        self._runs = runs

    def _m9(self) -> AgentTestRuns:
        if self._runs is None:
            raise ApiError("platform.unavailable", status=503)
        return self._runs

    @staticmethod
    def _admit(ctx: TenantContext, kinds: frozenset[str] = _PUBLIC) -> None:
        if ctx.credential not in kinds:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    async def _authorize(self, ctx: TenantContext, action: str, agent_id: str) -> None:
        """The gate of every test route, before anything else is read or called: the agent must
        exist in the caller's tenant (the wall, ``agent.not_found``), the caller must be able to
        see it (``agent.not_found`` again, so a stranger learns nothing), and hold ``action``.
        M1's answer alone is not enough: a role that holds an action tenant-wide is admitted for
        any id, another tenant's included, so existence is read here under the wall."""
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._agents._load(conn, agent_id)
        await self._agents.gate(ctx, action, agent_id)

    async def _authorize_draft(self, ctx: TenantContext, agent_id: str) -> None:
        """``_authorize`` for a read of the tests and their results, which belong to the draft:
        ``agent.not_found`` for a caller who cannot see the agent, ``auth.forbidden`` for one who
        may read or use it but may neither edit nor test it (``draft_access``)."""
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._agents._load(conn, agent_id)
        await self._agents.gate_draft(ctx, agent_id)

    async def _pin_reviewers(self, ctx: TenantContext, case: TestCase) -> TestCase:
        """Every reviewer assertion re-pinned to its reviewer's current published version."""
        pinned = []
        for assertion in case.assertions:
            try:
                validate_assertion(assertion)
            except ApiError:
                raise _invalid() from None
            if isinstance(assertion, ReviewerJudges):
                try:
                    current = await self._agents.current_published(ctx, assertion.reviewer.id)
                    await self._agents._authorizer.authorize(
                        ctx, READ, _target(assertion.reviewer.id)
                    )
                except ApiError:
                    raise _invalid() from None
                assertion = assertion.model_copy(
                    update={
                        "reviewer": DefinitionVersionRef(
                            kind="agent", id=current.id, version=current.version
                        )
                    }
                )
            pinned.append(assertion)
        return case.model_copy(update={"assertions": pinned})

    async def _draft_write(self, conn: AsyncConnection, ctx: TenantContext, agent_id: str) -> Any:
        """The agent row under ``FOR UPDATE`` (a published agent's draft too,
        OpenAgenticFramework#597), whose lock the caller holds; the revision
        is moved by the caller's write."""
        row = await self._agents._load(conn, agent_id, for_update=True)
        await self._agents._held_by_caller(conn, ctx, row.id)
        return row

    @staticmethod
    async def _bump(conn: AsyncConnection, row_id: uuid.UUID) -> None:
        await conn.execute(
            text(
                f"UPDATE {SCHEMA}.agents SET draft_revision = draft_revision + 1, "
                "updated_at = now() WHERE id = :id"
            ),
            {"id": row_id},
        )

    async def _audit(
        self, ctx: TenantContext, action: str, test_id: str, after: Any | None
    ) -> None:
        from oaf_kernel.audit import AuditEntry

        await self._agents._audit.record_audit(
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind="agent_test",
                target_id=test_id,
                before=None,
                after=None if after is None else after,
                at=self._clock(),
                request_id=ctx.request_id,
            ),
        )

    # --- the test routes ------------------------------------------------------------------

    async def list_tests(
        self, ctx: TenantContext, agent_id: str, params: PageParams
    ) -> Page[AgentTest]:
        self._admit(ctx)
        # The same gate as every other test route: an agent the caller cannot see is
        # ``agent.not_found``, before any test data is read; the tests are the draft's, so a
        # caller who may neither edit nor test the agent is refused.
        await self._authorize_draft(ctx, agent_id)
        after = _keyset(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._agents._load(conn, agent_id)
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_COLUMNS} FROM {SCHEMA}.agent_tests WHERE agent_id = :a "
                        "AND (CAST(:at AS timestamptz) IS NULL OR (created_at, id) > "
                        "(CAST(:at AS timestamptz), CAST(:id AS uuid))) "
                        "ORDER BY created_at, id LIMIT :limit"
                    ),
                    {
                        "a": row.id,
                        "at": None if after is None else after[0],
                        "id": None if after is None else after[1],
                        "limit": params.limit + 1,
                    },
                )
            ).all()
        page = rows[: params.limit]
        cursor = (
            encode_cursor({"at": page[-1].created_at.isoformat(), "id": str(page[-1].id)}, ctx)
            if len(rows) > params.limit
            else None
        )
        return Page[AgentTest](items=[_test(r) for r in page], next_cursor=cursor)

    async def create_test(
        self, ctx: TenantContext, agent_id: str, body: CreateAgentTestRequest
    ) -> AgentTest:
        self._admit(ctx)
        await self._authorize(ctx, EDIT, agent_id)
        case = await self._pin_reviewers(
            ctx, TestCase(input=body.input, assertions=list(body.assertions))
        )
        return await self._insert(ctx, agent_id, body.name, case)

    async def _insert(
        self, ctx: TenantContext, agent_id: str, name: str | None, case: TestCase
    ) -> AgentTest:
        test_id = new_id(TEST_PREFIX)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._draft_write(conn, ctx, agent_id)
            created = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.agent_tests (id, tenant_id, agent_id, name, "
                        "test_case, created_by) VALUES (:id, :t, :a, :n, CAST(:c AS jsonb), :by) "
                        f"RETURNING {_COLUMNS}"
                    ),
                    {
                        "id": to_uuid(test_id, TEST_PREFIX),
                        "t": _ten(ctx),
                        "a": row.id,
                        "n": name or "Test",
                        "c": _json(case.model_dump(mode="json", by_alias=True)),
                        "by": ctx.actor.id,
                    },
                )
            ).one()
            await self._bump(conn, row.id)
        test = _test(created)
        await self._audit(ctx, "agents.test.created", test.id, {"agent_id": agent_id})
        return test

    async def create_test_from_run(
        self, ctx: TenantContext, agent_id: str, body: CreateAgentTestFromRunRequest
    ) -> AgentTest:
        """A test whose input is the run's input and whose one assertion is that each top-level
        field of the run's output is what it was. A run that kept only its summary has neither:
        ``agent.run_data_not_kept``. The run must be one of this agent's."""
        self._admit(ctx)
        await self._authorize(ctx, EDIT, agent_id)
        run = await self._m9().get_run(ctx, body.run_id)
        if run.definition.kind != "agent" or run.definition.id != agent_id:
            raise ApiError("request.validation", status=400, details={"field": "run_id"})
        if run.summary_only or not run.data_kept or run.input is None or run.output is None:
            raise ApiError("agent.run_data_not_kept", status=409)
        if not run.output:
            raise _invalid()
        case = TestCase(
            input=dict(run.input),
            assertions=[ExactFields(fields={k: v for k, v in run.output.items()})],
        )
        return await self._insert(ctx, agent_id, f"From run {run.id}", case)

    async def update_test(
        self, ctx: TenantContext, agent_id: str, test_id: str, body: UpdateAgentTestRequest
    ) -> AgentTest:
        self._admit(ctx)
        await self._authorize(ctx, EDIT, agent_id)
        row_id = _test_uuid(test_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            current = (
                await conn.execute(
                    text(f"SELECT {_COLUMNS} FROM {SCHEMA}.agent_tests WHERE id = :id"),
                    {"id": row_id},
                )
            ).first()
        if current is None or from_uuid(current.agent_id, "agt") != agent_id:
            raise _not_found()
        case = TestCase.model_validate(current.test_case)
        if body.input is not None or body.assertions is not None:
            case = TestCase(
                input=case.input if body.input is None else body.input,
                assertions=case.assertions if body.assertions is None else body.assertions,
            )
        # Editing a test re-pins its reviewers (P3S-11): an improved reviewer needs a re-save.
        case = await self._pin_reviewers(ctx, case)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._draft_write(conn, ctx, agent_id)
            updated = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.agent_tests SET name = :n, test_case = CAST(:c AS "
                        f"jsonb), updated_at = now() WHERE id = :id AND agent_id = :a "
                        f"RETURNING {_COLUMNS}"
                    ),
                    {
                        "id": row_id,
                        "a": row.id,
                        "n": body.name or current.name,
                        "c": _json(case.model_dump(mode="json", by_alias=True)),
                    },
                )
            ).first()
            if updated is None:
                raise _not_found()
            await self._bump(conn, row.id)
        test = _test(updated)
        await self._audit(ctx, "agents.test.updated", test.id, {"agent_id": agent_id})
        return test

    async def delete_test(self, ctx: TenantContext, agent_id: str, test_id: str) -> None:
        self._admit(ctx)
        await self._authorize(ctx, EDIT, agent_id)
        row_id = _test_uuid(test_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            # The test first, as ``update_test`` reads it: another agent's or a missing one is
            # ``agent_test.not_found`` whoever holds the lock.
            found = (
                await conn.execute(
                    text(f"SELECT agent_id FROM {SCHEMA}.agent_tests WHERE id = :id"),
                    {"id": row_id},
                )
            ).first()
        if found is None or from_uuid(found.agent_id, "agt") != agent_id:
            raise _not_found()
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._draft_write(conn, ctx, agent_id)
            deleted = (
                await conn.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.agent_tests WHERE id = :id AND agent_id = :a "
                        "RETURNING id"
                    ),
                    {"id": row_id, "a": row.id},
                )
            ).first()
            if deleted is None:
                raise _not_found()
            await self._bump(conn, row.id)
        await self._audit(ctx, "agents.test.deleted", test_id, {"agent_id": agent_id})

    # --- running them ---------------------------------------------------------------------

    async def run_tests(
        self, ctx: TenantContext, agent_id: str, body: RunAgentTestsRequest
    ) -> TestRun:
        """One test snapshot of the draft as it is now, and one test run of it per test, each with
        its pending outcome row. A test id that is not this agent's is ``agent_test.not_found``,
        before anything is frozen or started.

        **The cases are read in the transaction that writes the snapshot** (``inside``), with the
        agent's row held at the snapshot's revision, so a test edited while this runs is graded
        either entirely before or entirely after: never a case of one revision against a snapshot
        of another. **The pending rows are committed with the snapshot, before any run starts**,
        with no run id yet; each gets its run id when ``start_run`` answers, so a run that ends
        before then still has its row (the run-end job retries until the id is there). A start
        that fails marks its row failed, and the snapshot is released if nothing is left
        pending."""
        self._admit(ctx)
        await self._authorize(ctx, TEST, agent_id)
        wanted: list[str] | None = None
        if body.test_ids is not None:
            wanted = list(dict.fromkeys(body.test_ids))
            if any(not self._is_test_id(t) for t in wanted):
                raise _not_found()
        runs = self._m9()
        chosen: list[tuple[uuid.UUID, str, TestCase]] = []
        frozen: dict[str, int] = {}

        async def read_and_hold(conn: AsyncConnection, agent: Any, snapshot_id: str) -> None:
            tests = (
                await conn.execute(
                    text(
                        f"SELECT {_COLUMNS} FROM {SCHEMA}.agent_tests WHERE agent_id = :a "
                        "ORDER BY created_at, id"
                    ),
                    {"a": agent.id},
                )
            ).all()
            picked = list(tests)
            if wanted is not None:
                by_id = {from_uuid(t.id, TEST_PREFIX): t for t in tests}
                if any(t not in by_id for t in wanted):
                    raise _not_found()
                picked = [by_id[t] for t in wanted]
            frozen["revision"] = int(agent.draft_revision)
            for test in picked:
                case = TestCase.model_validate(test.test_case)
                row = (
                    await conn.execute(
                        text(
                            f"INSERT INTO {SCHEMA}.agent_test_results (tenant_id, agent_id, "
                            "test_id, draft_revision, test_case, snapshot_id) VALUES (:t, :a, "
                            ":test, :rev, CAST(:c AS jsonb), :snap) RETURNING id"
                        ),
                        {
                            "t": _ten(ctx),
                            "a": agent.id,
                            "test": test.id,
                            "rev": agent.draft_revision,
                            "c": _json(case.model_dump(mode="json", by_alias=True)),
                            "snap": snapshot_id,
                        },
                    )
                ).one()
                chosen.append((row.id, from_uuid(test.id, TEST_PREFIX), case))

        snapshot_id = await self._agents.freeze_draft_for_test(ctx, agent_id, inside=read_and_hold)
        entries: list[TestRunEntry] = []
        for result_id, test_id, case in chosen:
            try:
                run = await runs.start_run(
                    ctx,
                    StartRunRequest(
                        definition=DefinitionRef(
                            kind="agent", id=agent_id, test_snapshot_id=snapshot_id
                        ),
                        input=case.input,
                        test=True,
                        idempotency_key=f"agent-test:{snapshot_id}:{test_id}",
                    ),
                )
            except Exception:
                await self._record_failed_starts(ctx, snapshot_id, [r for r, _, _ in chosen])
                raise
            async with scoped_transaction(self._engine, ctx) as conn:
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.agent_test_results SET run_id = :run "
                        "WHERE id = :id AND run_id IS NULL AND passed IS NULL"
                    ),
                    {"id": result_id, "run": run.id},
                )
            entries.append(TestRunEntry(test_id=test_id, run_id=run.id))
        if not chosen:
            # Nothing will run on it, so nothing will release it at a run's end.
            await self._agents.release_test_snapshot(ctx, snapshot_id)
        return TestRun(
            agent_id=agent_id,
            snapshot_id=snapshot_id,
            draft_revision=frozen["revision"],
            runs=entries,
        )

    @staticmethod
    def _is_test_id(test_id: str) -> bool:
        try:
            to_uuid(test_id, TEST_PREFIX)
        except ApiError:
            return False
        return True

    async def _record_failed_starts(
        self, ctx: TenantContext, snapshot_id: str, result_ids: list[uuid.UUID]
    ) -> None:
        """Every row of this call still without a run is failed (its run was never started), and
        the snapshot is released once nothing of it is pending: a run that already ended may have
        found these rows pending and left the release to whoever finished last, which is here."""
        async with scoped_transaction(self._engine, ctx) as conn:
            # The snapshot's rows locked in id order, as the run-end job locks them, so the last
            # of the two to finish sees the other's outcome.
            await conn.execute(
                text(
                    f"SELECT id FROM {SCHEMA}.agent_test_results WHERE snapshot_id = :snap "
                    "ORDER BY id FOR UPDATE"
                ),
                {"snap": snapshot_id},
            )
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.agent_test_results SET passed = false, "
                    "completed_at = now() WHERE id = ANY(:ids) AND run_id IS NULL "
                    "AND passed IS NULL"
                ),
                {"ids": result_ids},
            )
            pending = (
                await conn.execute(
                    text(
                        f"SELECT 1 FROM {SCHEMA}.agent_test_results WHERE snapshot_id = :snap "
                        "AND passed IS NULL LIMIT 1"
                    ),
                    {"snap": snapshot_id},
                )
            ).first()
            if pending is None:
                await conn.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.version_references "
                        "WHERE referrer_kind = :k AND referrer_id = :rid"
                    ),
                    {"k": SNAPSHOT_REFERRER, "rid": snapshot_id},
                )

    async def start_test_run(
        self, ctx: TenantContext, agent_id: str, body: StartAgentTestRunRequest
    ) -> str:
        """One ad-hoc test run on a snapshot frozen now (the profile's test panel); no outcome is
        recorded for it. The run id. The snapshot is released at the run's end (the run-end job),
        or here if the run could not be started.

        The meta assistant's ``run (on-behalf-of)`` is admitted with ``approved_action_id``
        (section 3, R14, R26): without one, or with one M9 would not admit for this call, nothing
        is frozen and no run starts. The approval is checked when the snapshot is frozen and
        used up only once M9 has started the run (OpenAgenticFramework#76), so a refused start
        leaves it usable for the retry. M9's key for that start is the approval's own, so one
        approval starts at most one run however many requests carry it."""
        self._admit(ctx, _ASSISTED)
        await self._authorize(ctx, TEST, agent_id)
        runs = self._m9()
        frozen = await self._agents.freeze_approved_draft_for_test(
            ctx, agent_id, approved_action_id=body.approved_action_id
        )
        snapshot_id = frozen.snapshot_id
        key = (
            f"agent-test-run:{snapshot_id}"
            if frozen.call is None
            else f"agent-test-run:{body.approved_action_id}"
        )
        try:
            run = await runs.start_run(
                ctx,
                StartRunRequest(
                    definition=DefinitionRef(
                        kind="agent", id=agent_id, test_snapshot_id=snapshot_id
                    ),
                    input=body.input,
                    test=True,
                    thread_key=body.thread_key,
                    idempotency_key=key,
                ),
            )
        except Exception:
            await self._agents.release_test_snapshot(ctx, snapshot_id)
            raise
        # Used up now that the run exists. Checked at the freeze, so a refusal here is a race
        # with another request using the same approval, which M9's key already gave this run.
        await self._agents.use_test_approval(ctx, body.approved_action_id, frozen)
        # Every write is audited (section 3): who started a test run of which draft, and as which
        # source. The meta assistant's record of its forward call finds this entry (M15).
        await self._agents._record(
            ctx,
            "agents.test_run.started",
            agent_id,
            None,
            {"run_id": run.id, "snapshot_id": snapshot_id},
        )
        return run.id

    async def list_results(
        self,
        ctx: TenantContext,
        agent_id: str,
        params: PageParams,
        *,
        snapshot_id: str | None = None,
    ) -> Page[AgentTestResult]:
        """The agent's outcomes, newest first; only one test snapshot's with ``snapshot_id``."""
        self._admit(ctx)
        # The same gate as every other test route: an agent the caller cannot see is
        # ``agent.not_found``, before any test data is read; the tests are the draft's, so a
        # caller who may neither edit nor test the agent is refused.
        await self._authorize_draft(ctx, agent_id)
        after = _keyset(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._agents._load(conn, agent_id)
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_RESULT_COLUMNS} FROM {SCHEMA}.agent_test_results "
                        "WHERE agent_id = :a AND (CAST(:snap AS text) IS NULL OR "
                        "snapshot_id = :snap) AND (CAST(:at AS timestamptz) IS NULL OR "
                        "(created_at, id) < (CAST(:at AS timestamptz), CAST(:id AS uuid))) "
                        "ORDER BY created_at DESC, id DESC LIMIT :limit"
                    ),
                    {
                        "a": row.id,
                        "snap": snapshot_id,
                        "at": None if after is None else after[0],
                        "id": None if after is None else after[1],
                        "limit": params.limit + 1,
                    },
                )
            ).all()
        page = rows[: params.limit]
        cursor = (
            encode_cursor({"at": page[-1].created_at.isoformat(), "id": str(page[-1].id)}, ctx)
            if len(rows) > params.limit
            else None
        )
        return Page[AgentTestResult](items=[_result(r) for r in page], next_cursor=cursor)
