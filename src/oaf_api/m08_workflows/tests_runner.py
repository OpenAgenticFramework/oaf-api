# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's workflow tests and test runs (contract M08 section 3 *Pinned samples, tests and test
runs*, design 6.8; oaf-api#60, phase 4 Task 7b). The patterns are M6's agent tests (oaf-api#51).

A test is a saved input plus assertions in the kernel's shared format (``oaf_kernel.testformat``)
and, optionally, the node whose output items the assertions read (``node_id``; null reads the
run's output). **Writing a test is a draft write**: the workflow must be a draft, the caller must
hold its live edit lock, and every test change moves ``draft_revision``, so an outcome recorded
against an older revision no longer counts for publish (step 10).

**A test run** goes through M9. ``runWorkflowTests`` freezes the draft once
(``freeze_draft_for_test``) and, in the transaction that writes the snapshot, reads the tests and
writes one **pending** ``workflow_test_results`` row per test -- the draft revision, the snapshot,
the case and the node **as they were run** -- before any run is started. Then one test run per
test (``M09.start_run`` with ``DefinitionRef(kind="workflow", version=None, test_snapshot_id)``
and ``test=True``), and each row gets its run id. A start that fails deletes the rows of that call
still without a run: nothing was run, so nothing is recorded, and publish counts the test as not
passing. ``startWorkflowTestRun`` starts one ad-hoc test run on a snapshot frozen now and records
no outcome; from the meta assistant it needs an approved action, checked **inside** the
transaction that freezes the snapshot, so a refused approval freezes nothing, and used once only
after M9 has started the run, at the snapshot's revision (oaf-api#594), so a refused start does
not spend it and an approval is never spent on a snapshot of another revision. That approval
names the **input** it approved as well (``request_digest``): the operation, the target and the
revision are the same for every input of one draft, so without the digest one input is approved
and another is run.

``createWorkflowTestFromSample`` (oaf-api#520) is ``createWorkflowTest`` with the case read from a
pinned sample: the source run's input becomes the input, and the sample's items become one "exact
fields" assertion on that node's output items.

The outcome is the ``run.run.*`` event job's (``consumer.py``); the application login cannot
write one (``0002_workflow_tests``).

**One gate on every route**, M6's: the workflow is read under the tenant wall first, then the
caller's standing on it, then the action. Another tenant's workflow, or one the caller cannot
read, is ``workflow.not_found`` before any test data is read or M9 is called.
"""

import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.contracts.m08_workflows import (
    ERROR_CODES,
    WorkflowGraph,
    WorkflowTestRunSample,
    digest_body_of_test_run,
)
from oaf_kernel.contracts.m09_orchestrator import (
    ConfirmedCall,
    DefinitionRef,
    Run,
    StartRunRequest,
)
from oaf_kernel.db import scoped_transaction
from oaf_kernel.definitions import DefinitionVersionRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.pagination import PageParams, encode_cursor
from oaf_kernel.testformat import ExactFields, ReviewerJudges, TestCase, validate_assertion
from oaf_kernel.undo import body_digest
from oaf_kernel.workflows.shapes import tested_digest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m08_workflows.publish import content_hash, unavailable
from oaf_api.m08_workflows.samples import WorkflowSamples
from oaf_api.m08_workflows.service import (
    EDIT,
    READ,
    SCHEMA,
    TEST_PREFIX,
    PostgresWorkflows,
    _graph,
    _json,
    _keyset,
    _settings,
    _target,
    _ten,
)
from oaf_api.m08_workflows.test_input import TriggerSampler, input_from_trigger
from oaf_api.m08_workflows.types import (
    StartWorkflowTestRunRequest,
    WorkflowTest,
    WorkflowTestCreate,
    WorkflowTestFromSample,
    WorkflowTestPage,
    WorkflowTestResult,
    WorkflowTestResultPage,
    WorkflowTestRunStarted,
    WorkflowTestsStarted,
    WorkflowTestUpdate,
)

__all__ = [
    "RESULT_PREFIX",
    "PostgresWorkflowTests",
    "WorkflowTestRuns",
    "request_digest",
    "sample_assertions",
]

#: Ids at the boundary (section 1): ``wtst_`` for a test, ``wtr_`` for a result.
RESULT_PREFIX = "wtr"

_PUBLIC: frozenset[CredentialKind] = frozenset({"session", "api_key"})
_ASSISTED: frozenset[CredentialKind] = frozenset({"session", "api_key", "run"})
_COLUMNS = "id, workflow_id, name, node_id, test_case, created_at"
_RESULT_COLUMNS = "id, test_id, run_id, test_snapshot_id, passed, failures, completed_at"


class WorkflowTestRuns(Protocol):
    """``M09.start_run``, over oaf-orchestrator's internal listener under the caller's
    credential."""

    async def start_run(self, ctx: TenantContext, request: StartRunRequest) -> Run: ...


def request_digest(body: StartWorkflowTestRunRequest) -> str:
    """``ConfirmedCall.request_digest`` for ``startWorkflowTestRun``: the request's **input**,
    and nothing else (oaf-kernel#204).

    The operation, the target and the draft revision do not pin a body, so without this an
    approval of one input allows a run of another: the same ``ConfirmedCall``, a different
    ``input``. M9 fixes the encoding (``body_digest``: sha256 of canonical JSON) and the
    comparison; which fields of the request it covers is the operation's own, and here the request
    carries one field that the revision does not already pin. ``approved_action_id`` is **not**
    digested and cannot be: it does not exist when the action is created, so an approval that
    bound it could never be matched by the call that carries it.

    The value is a mapping keyed by the field name, so a field digested later changes the value
    for every caller at once rather than quietly matching an older one. The box digests an agent
    test run over the same shape, but over **both** of that request's fields (``input`` and
    ``thread_key``, the second as ``null`` when it is absent); a workflow test run has no thread
    key, so this mapping has one key and the two values are not interchangeable.
    """
    # 2026-11-28 (OpenAgenticFramework#612 point 3): a given input digests as before; a test with
    # the trigger's sample digests as ``{"input_source": "trigger"}``, so the person approves "the
    # newest item from the trigger, fetched when the test starts" and never a particular item.
    return body_digest(digest_body_of_test_run(body.input, body.source()))


def _not_found() -> ApiError:
    return ApiError("workflow_test.not_found", status=ERROR_CODES["workflow_test.not_found"])


def _invalid(field: str) -> ApiError:
    return ApiError("request.validation", status=400, details={"field": field})


def _test_uuid(test_id: str) -> uuid.UUID:
    try:
        return to_uuid(test_id, TEST_PREFIX)
    except ApiError:
        raise _not_found() from None


def _test(row: Any) -> WorkflowTest:
    case = TestCase.model_validate(row.test_case)
    return WorkflowTest(
        id=from_uuid(row.id, TEST_PREFIX),
        workflow_id=from_uuid(row.workflow_id, "wf"),
        name=row.name,
        input=case.input,
        node_id=row.node_id,
        assertions=list(case.assertions),
    )


def _result(row: Any) -> WorkflowTestResult:
    return WorkflowTestResult(
        id=from_uuid(row.id, RESULT_PREFIX),
        test_id=from_uuid(row.test_id, TEST_PREFIX),
        run_id=row.run_id,
        test_snapshot_id=from_uuid(row.test_snapshot_id, "wfs"),
        passed=bool(row.passed),
        failures=[str(f) for f in row.failures or []],
        created_at=row.completed_at,
    )


def sample_assertions(items: list[dict[str, Any]]) -> list[ExactFields]:
    """A pinned sample's items as one "exact fields" assertion on the node's output items: one
    path per field (``items.<index>.<field>``), so a field the node adds later does not fail the
    test. A field whose name cannot be a path segment (empty, or holding a ``.``) is not
    reachable that way, so that item is asserted whole; no fields at all assert the items as
    they were."""
    fields: dict[str, Any] = {}
    for index, item in enumerate(items):
        if any(not key or "." in key for key in item):
            fields[f"items.{index}"] = item
            continue
        for key, value in item.items():
            fields[f"items.{index}.{key}"] = value
    return [ExactFields(fields=fields or {"items": list(items)})]


def _case_json(case: TestCase) -> str:
    return _json(case.model_dump(mode="json", by_alias=True))


class PostgresWorkflowTests:
    """``listWorkflowTests``, ``createWorkflowTest``, ``updateWorkflowTest``,
    ``deleteWorkflowTest``, ``runWorkflowTests``, ``listWorkflowTestResults`` and
    ``startWorkflowTestRun``."""

    def __init__(
        self,
        engine: AsyncEngine,
        workflows: PostgresWorkflows,
        *,
        runs: WorkflowTestRuns | None = None,
        samples: WorkflowSamples | None = None,
        triggers: TriggerSampler | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """``runs`` is M9 (oaf-orchestrator's internal listener); unbound, every operation that
        starts a run answers ``platform.unavailable``. ``samples`` is this module's pinned samples,
        which ``createWorkflowTestFromSample`` reads; unbound, it answers the same."""
        self._engine = engine
        self._workflows = workflows
        self._runs = runs
        self._samples = samples
        # M11's ``sample_watcher`` (OpenAgenticFramework#612): a feed workflow's test input.
        # Unbound, a test that asks for the trigger's sample of a feed answers 503.
        self._triggers = triggers
        self._clock = clock or (lambda: datetime.now(UTC))

    def use_runs(self, runs: WorkflowTestRuns) -> None:
        self._runs = runs

    def _m9(self) -> WorkflowTestRuns:
        if self._runs is None:
            raise unavailable("M9 (test runs)")
        return self._runs

    @staticmethod
    def _admit(ctx: TenantContext, kinds: frozenset[CredentialKind] = _PUBLIC) -> None:
        if ctx.credential not in kinds:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    async def _gate(self, ctx: TenantContext, action: str, workflow_id: str) -> None:
        """The gate of every test route, before anything else is read or called: the workflow
        must exist in the caller's tenant (the wall), the caller must be able to read it
        (``workflow.not_found`` again, so a stranger learns nothing), and hold ``action``. M1's
        answer alone is not enough: a role holding an action tenant-wide is admitted for any id,
        another tenant's included, so existence is read here under the wall. The assistant's run
        is asked ``action`` alone (its ``workflow.read`` is ``pinned_child``, as publish says)."""
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._workflows._load(conn, workflow_id)
        if ctx.credential == "run":
            await self._workflows._authorizer.authorize(ctx, action, _target(workflow_id))
        else:
            await self._workflows._authorized(ctx, action, workflow_id)

    async def _pin_reviewers(self, ctx: TenantContext, case: TestCase) -> TestCase:
        """Every assertion checked, and every reviewer assertion re-pinned to its reviewer's
        current published version (P3S-11, as M6's): an unpublished reviewer, or one the caller
        cannot read, is ``request.validation`` on ``assertions``."""
        agents = self._workflows._agents
        pinned = []
        for assertion in case.assertions:
            try:
                validate_assertion(assertion)
            except ApiError:
                raise _invalid("assertions") from None
            if isinstance(assertion, ReviewerJudges):
                if agents is None:
                    raise unavailable("M6 (reviewer pins)")
                try:
                    await self._workflows._authorizer.authorize(
                        ctx, "agent.read", _agent_target(assertion.reviewer.id)
                    )
                    current = await agents.current_published(ctx, assertion.reviewer.id)
                except ApiError as exc:
                    if exc.code in ("platform.unavailable", "auth.unauthenticated"):
                        raise
                    raise _invalid("assertions") from None
                assertion = assertion.model_copy(
                    update={
                        "reviewer": DefinitionVersionRef(
                            kind="agent", id=current.id, version=current.version
                        )
                    }
                )
            pinned.append(assertion)
        return case.model_copy(update={"assertions": pinned})

    async def _draft_write(
        self, conn: AsyncConnection, ctx: TenantContext, workflow_id: str
    ) -> Any:
        """The workflow's row ``FOR UPDATE`` (a published one's draft too,
        OpenAgenticFramework#597), whose live lock the caller holds. The caller's write moves the
        revision (``_bump``)."""
        row = await self._workflows._load(conn, workflow_id, for_update=True)
        await self._workflows._held_by_caller(conn, ctx, row.id)
        return row

    @staticmethod
    async def _bump(conn: AsyncConnection, row_id: uuid.UUID) -> None:
        await conn.execute(
            text(
                f"UPDATE {SCHEMA}.workflows SET draft_revision = draft_revision + 1, "
                "updated_at = now() WHERE id = :id"
            ),
            {"id": row_id},
        )

    async def _audit(
        self, ctx: TenantContext, action: str, workflow_id: str, after: dict[str, Any]
    ) -> None:
        """Ids only: a test's input and expected values are the builder's data and can hold
        anything, and the audit outlives the test (``service._audited``'s reason)."""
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
                after=after,
                at=self._clock(),
                request_id=ctx.request_id,
            ),
        )

    # --- the test routes ------------------------------------------------------------------

    async def list_tests(
        self, ctx: TenantContext, workflow_id: str, params: PageParams
    ) -> WorkflowTestPage:
        """``listWorkflowTests``, oldest first."""
        self._admit(ctx)
        await self._gate(ctx, READ, workflow_id)
        after = _keyset(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._workflows._load(conn, workflow_id)
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_COLUMNS} FROM {SCHEMA}.workflow_tests WHERE workflow_id = :w "
                        "AND (CAST(:at AS timestamptz) IS NULL OR (created_at, id) > "
                        "(CAST(:at AS timestamptz), CAST(:id AS uuid))) "
                        "ORDER BY created_at, id LIMIT :limit"
                    ),
                    {
                        "w": row.id,
                        "at": None if after is None else after[0],
                        "id": None if after is None else after[1],
                        "limit": params.limit + 1,
                    },
                )
            ).all()
        page = rows[: params.limit]
        cursor = (
            encode_cursor({"at": page[-1].created_at.isoformat(), "id": str(page[-1].id)}, ctx)
            if len(rows) > params.limit and page
            else None
        )
        return WorkflowTestPage(items=[_test(r) for r in page], next_cursor=cursor)

    async def create_test(
        self, ctx: TenantContext, workflow_id: str, body: WorkflowTestCreate
    ) -> WorkflowTest:
        """``createWorkflowTest``: a draft write under the caller's lock."""
        self._admit(ctx)
        await self._gate(ctx, EDIT, workflow_id)
        case = await self._pin_reviewers(
            ctx, TestCase(input=body.input, assertions=list(body.assertions))
        )
        test = await self._insert(ctx, workflow_id, body.name, body.node_id, case)
        await self._audit(ctx, "workflows.test.created", workflow_id, {"test_id": test.id})
        return test

    async def create_test_from_sample(
        self,
        ctx: TenantContext,
        workflow_id: str,
        sample_id: str,
        body: WorkflowTestFromSample | None = None,
    ) -> WorkflowTest:
        """``createWorkflowTestFromSample``: one call, a draft write under the caller's lock as
        ``createWorkflowTest`` is. The sample must be this workflow's (anything else, another
        workflow's included, is ``sample.not_found``); the test's input is its source run's input,
        its node the sample's node, and its one assertion the sample's items
        (``sample_assertions``). A sample stored as a file is read back through M18."""
        self._admit(ctx)
        await self._gate(ctx, EDIT, workflow_id)
        if self._samples is None:
            raise unavailable("M8 pinned samples")
        sample = await self._samples.load_sample(ctx, sample_id)
        if sample.workflow_id != workflow_id:
            raise ApiError("sample.not_found", status=ERROR_CODES["sample.not_found"])
        run_input = await self._samples.source_input(ctx, sample)
        case = await self._pin_reviewers(
            ctx, TestCase(input=run_input, assertions=list(sample_assertions(sample.items)))
        )
        name = body.name if body is not None and body.name else f"from sample {sample.id}"
        test = await self._insert(ctx, workflow_id, name, sample.node_id, case)
        await self._audit(
            ctx,
            "workflows.test.created",
            workflow_id,
            {"test_id": test.id, "sample_id": sample.id},
        )
        return test

    async def _insert(
        self,
        ctx: TenantContext,
        workflow_id: str,
        name: str,
        node_id: str | None,
        case: TestCase,
    ) -> WorkflowTest:
        """One test row, in the transaction that holds the draft (``_draft_write``) and moves its
        revision."""
        test_id = new_id(TEST_PREFIX)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._draft_write(conn, ctx, workflow_id)
            created = (
                await conn.execute(
                    text(
                        f"INSERT INTO {SCHEMA}.workflow_tests (id, tenant_id, workflow_id, name, "
                        "node_id, test_case, created_by) VALUES (:id, :t, :w, :n, :node, "
                        f"CAST(:c AS jsonb), :by) RETURNING {_COLUMNS}"
                    ),
                    {
                        "id": to_uuid(test_id, TEST_PREFIX),
                        "t": _ten(ctx),
                        "w": row.id,
                        "n": name,
                        "node": node_id,
                        "c": _case_json(case),
                        "by": ctx.actor.id,
                    },
                )
            ).one()
            await self._bump(conn, row.id)
        return _test(created)

    async def _owned_test(self, ctx: TenantContext, workflow_id: str, test_id: str) -> Any:
        """The test, which must be this workflow's: another workflow's, another tenant's or a
        missing one is ``workflow_test.not_found``, whoever holds the lock."""
        row_id = _test_uuid(test_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(f"SELECT {_COLUMNS} FROM {SCHEMA}.workflow_tests WHERE id = :id"),
                    {"id": row_id},
                )
            ).first()
        if found is None or from_uuid(found.workflow_id, "wf") != workflow_id:
            raise _not_found()
        return found

    async def update_test(
        self, ctx: TenantContext, workflow_id: str, test_id: str, body: WorkflowTestUpdate
    ) -> WorkflowTest:
        """``updateWorkflowTest``: a given field replaces that field; editing a test re-pins its
        reviewers (P3S-11)."""
        self._admit(ctx)
        await self._gate(ctx, EDIT, workflow_id)
        current = await self._owned_test(ctx, workflow_id, test_id)
        given = body.model_fields_set
        case = TestCase.model_validate(current.test_case)
        case = TestCase(
            input=case.input if body.input is None else body.input,
            assertions=case.assertions if body.assertions is None else body.assertions,
        )
        case = await self._pin_reviewers(ctx, case)
        node_id = body.node_id if "node_id" in given else current.node_id
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._draft_write(conn, ctx, workflow_id)
            updated = (
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.workflow_tests SET name = :n, node_id = :node, "
                        "test_case = CAST(:c AS jsonb), updated_at = now() "
                        f"WHERE id = :id AND workflow_id = :w RETURNING {_COLUMNS}"
                    ),
                    {
                        "id": current.id,
                        "w": row.id,
                        "n": body.name or current.name,
                        "node": node_id,
                        "c": _case_json(case),
                    },
                )
            ).first()
            if updated is None:
                raise _not_found()
            await self._bump(conn, row.id)
        test = _test(updated)
        await self._audit(ctx, "workflows.test.updated", workflow_id, {"test_id": test.id})
        return test

    async def delete_test(self, ctx: TenantContext, workflow_id: str, test_id: str) -> None:
        """``deleteWorkflowTest``; its results go with it (the key's ``ON DELETE CASCADE``)."""
        self._admit(ctx)
        await self._gate(ctx, EDIT, workflow_id)
        current = await self._owned_test(ctx, workflow_id, test_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._draft_write(conn, ctx, workflow_id)
            deleted = (
                await conn.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.workflow_tests WHERE id = :id AND workflow_id = :w "
                        "RETURNING id"
                    ),
                    {"id": current.id, "w": row.id},
                )
            ).first()
            if deleted is None:
                raise _not_found()
            await self._bump(conn, row.id)
        await self._audit(ctx, "workflows.test.deleted", workflow_id, {"test_id": test_id})

    # --- running them ---------------------------------------------------------------------

    async def run_tests(self, ctx: TenantContext, workflow_id: str) -> WorkflowTestsStarted:
        """``runWorkflowTests``: one test snapshot of the draft as it is now, and one test run of
        it per test, each with its pending outcome row (the module docstring)."""
        self._admit(ctx)
        await self._gate(ctx, EDIT, workflow_id)
        runs = self._m9()
        chosen: list[tuple[uuid.UUID, str, dict[str, Any]]] = []
        records: list[uuid.UUID] = []

        async def read_and_hold(conn: AsyncConnection, workflow: Any, snapshot_id: str) -> None:
            tests = (
                await conn.execute(
                    text(
                        f"SELECT {_COLUMNS} FROM {SCHEMA}.workflow_tests WHERE workflow_id = :w "
                        "ORDER BY created_at, id"
                    ),
                    {"w": workflow.id},
                )
            ).all()
            for test in tests:
                case = TestCase.model_validate(test.test_case)
                pending = (
                    await conn.execute(
                        text(
                            f"INSERT INTO {SCHEMA}.workflow_test_results (tenant_id, "
                            "workflow_id, test_id, test_snapshot_id, draft_revision, test_case, "
                            "node_id) VALUES (:t, :w, :test, :snap, :rev, CAST(:c AS jsonb), "
                            ":node) RETURNING id"
                        ),
                        {
                            "t": _ten(ctx),
                            "w": workflow.id,
                            "test": test.id,
                            "snap": to_uuid(snapshot_id, "wfs"),
                            "rev": workflow.draft_revision,
                            "c": _case_json(case),
                            "node": test.node_id,
                        },
                    )
                ).one()
                record = await insert_test_run(conn, ctx, workflow, snapshot_id, "runWorkflowTests")
                records.append(record)
                chosen.append((pending.id, from_uuid(test.id, TEST_PREFIX), case.input))

        snapshot_id = await self._workflows.freeze_draft_for_test(
            ctx, workflow_id, inside=read_and_hold
        )
        run_ids: list[str] = []
        for result_id, test_id, test_input in chosen:
            try:
                run = await runs.start_run(
                    ctx,
                    StartRunRequest(
                        definition=DefinitionRef(
                            kind="workflow",
                            id=workflow_id,
                            version=None,
                            test_snapshot_id=snapshot_id,
                        ),
                        input=test_input,
                        test=True,
                        idempotency_key=f"workflow-test:{snapshot_id}:{test_id}",
                    ),
                )
            except Exception:
                await self._drop_unstarted(ctx, snapshot_id, [r for r, _, _ in chosen])
                await drop_test_runs(self._engine, ctx, records[len(run_ids) :])
                raise
            async with scoped_transaction(self._engine, ctx) as conn:
                await conn.execute(
                    text(
                        f"UPDATE {SCHEMA}.workflow_test_results SET run_id = :run "
                        "WHERE id = :id AND run_id IS NULL"
                    ),
                    {"id": result_id, "run": run.id},
                )
                await name_test_run(conn, records[len(run_ids)], run.id)
            run_ids.append(run.id)
        return WorkflowTestsStarted(test_snapshot_id=snapshot_id, run_ids=run_ids)

    async def _drop_unstarted(
        self, ctx: TenantContext, snapshot_id: str, result_ids: list[uuid.UUID]
    ) -> None:
        """The rows of this call whose run was never started are deleted: nothing ran, so there
        is nothing to record, and a run-end job of this snapshot stops waiting for them. The
        snapshot's rows are locked in id order first, as the run-end job locks them."""
        async with scoped_transaction(self._engine, ctx) as conn:
            await conn.execute(
                text(
                    f"SELECT id FROM {SCHEMA}.workflow_test_results "
                    "WHERE test_snapshot_id = :snap ORDER BY id FOR UPDATE"
                ),
                {"snap": to_uuid(snapshot_id, "wfs")},
            )
            await conn.execute(
                text(
                    f"DELETE FROM {SCHEMA}.workflow_test_results "
                    "WHERE id = ANY(:ids) AND run_id IS NULL"
                ),
                {"ids": result_ids},
            )

    async def start_test_run(
        self, ctx: TenantContext, workflow_id: str, body: StartWorkflowTestRunRequest
    ) -> WorkflowTestRunStarted:
        """``startWorkflowTestRun``: one ad-hoc test run on a snapshot frozen now; no outcome is
        recorded for it. From the meta assistant's ``run (on-behalf-of)`` only with an approved
        action for ``startWorkflowTestRun`` at the draft's revision and content hash **and for
        this input** (``request_digest``).

        That approval is **checked** inside the snapshot's transaction (a refusal freezes
        nothing) and **used only after M9 has started the run**, at the snapshot's revision and
        content hash (oaf-api#594): a start M9 refuses leaves the person's approval usable for the
        retry, where using it first spent it on a run that never existed. M9's idempotency key
        for that start is the approval's own, so one approval starts at most one run however
        many requests carry it. M9 starts it as a root run for the assistant's user (contract M9
        section 2, "a test run through M06/M08, started for the on-behalf-of user"), not as a
        child of the assistant's run."""
        self._admit(ctx, _ASSISTED)
        await self._gate(ctx, EDIT, workflow_id)
        assistant = ctx.credential == "run"
        approvals = self._workflows._approvals
        if assistant:
            if body.approved_action_id is None:
                raise ApiError(
                    "workflow.confirmation_required",
                    status=ERROR_CODES["workflow.confirmation_required"],
                )
            if approvals is None:
                raise unavailable("M9 (approved actions)")
        runs = self._m9()
        source = body.source()
        # The input, before anything is frozen or started (OpenAgenticFramework#612): the given
        # one, or a real sample from the trigger the run starts at. A sample that cannot be had
        # is ``workflow.trigger_sample_failed`` / ``workflow.test_input_required`` and spends
        # nothing, an approval included.
        sampled_at: int | None = None
        if source == "given":
            assert body.input is not None
            run_input = body.input
            sample = WorkflowTestRunSample(source="given")
        else:
            # The draft row as ``_gate`` already admitted it, read under the wall and not through
            # ``getWorkflow``: that asks ``workflow.read``, which M1 refuses the assistant's run
            # while it serves ``startWorkflowTestRun`` (it is admitted only to this operation's
            # own action), and the refusal came back as ``workflow.not_found`` for the very
            # workflow it was testing (OpenAgenticFramework#627).
            async with scoped_transaction(self._engine, ctx) as conn:
                draft = await self._workflows._load(conn, workflow_id)
            sampled_at = int(draft.draft_revision)
            run_input, sample = await input_from_trigger(
                ctx, _graph(draft), self._triggers, now=self._clock
            )
        approved: list[tuple[ConfirmedCall, str]] = []
        records: list[uuid.UUID] = []

        async def check_approval(conn: AsyncConnection, workflow: Any, snapshot_id: str) -> None:
            await record(conn, workflow, snapshot_id)
            if sampled_at is not None and int(workflow.draft_revision) != sampled_at:
                # The draft changed while its trigger was sampled: the snapshot would run another
                # graph than the one the sample was taken for. Nothing is frozen; ask again.
                raise ApiError("workflow.stale_draft", status=ERROR_CODES["workflow.stale_draft"])
            if not assistant:
                return
            assert body.approved_action_id is not None
            digest = content_hash(
                workflow.name, workflow.description, _graph(workflow), _settings(workflow)
            )
            call = ConfirmedCall(
                operation_id="startWorkflowTestRun",
                target_kind="workflow",
                target_id=workflow_id,
                revision=int(workflow.draft_revision),
                request_digest=request_digest(body),
            )
            await self._workflows._check_approval(ctx, body.approved_action_id, call, digest)
            approved.append((call, digest))

        async def record(conn: AsyncConnection, workflow: Any, snapshot_id: str) -> None:
            # The publish gate's record (OpenAgenticFramework#628), in the snapshot's own
            # transaction: the digest is the frozen row's, never a later edit's. A refusal below
            # rolls it back with the snapshot.
            records.append(
                await insert_test_run(conn, ctx, workflow, snapshot_id, "startWorkflowTestRun")
            )

        snapshot_id = await self._workflows.freeze_draft_for_test(
            ctx, workflow_id, inside=check_approval
        )
        key = (
            f"workflow-test-run:{body.approved_action_id}"
            if assistant
            else f"workflow-test-run:{snapshot_id}"
        )
        try:
            run = await runs.start_run(
                ctx,
                StartRunRequest(
                    definition=DefinitionRef(
                        kind="workflow",
                        id=workflow_id,
                        version=None,
                        test_snapshot_id=snapshot_id,
                    ),
                    input=run_input,
                    test=True,
                    idempotency_key=key,
                ),
            )
        except Exception:
            await drop_test_runs(self._engine, ctx, records)
            raise
        async with scoped_transaction(self._engine, ctx) as conn:
            await name_test_run(conn, records[-1], run.id)
        # Audited before the approval is used: the run exists whether or not the use succeeds.
        await self._audit(
            ctx,
            "workflows.test_run.started",
            workflow_id,
            {"run_id": run.id, "test_snapshot_id": snapshot_id},
        )
        if assistant:
            assert body.approved_action_id is not None and approved
            call, digest = approved[-1]
            await self._workflows._consume(ctx, body.approved_action_id, call, digest)
        return WorkflowTestRunStarted(run_id=run.id, test_snapshot_id=snapshot_id, sample=sample)

    async def list_results(
        self, ctx: TenantContext, workflow_id: str, test_id: str | None, params: PageParams
    ) -> WorkflowTestResultPage:
        """``listWorkflowTestResults``: recorded outcomes, newest first; a run still going has
        none yet. ``test_id`` narrows to one test (another workflow's is
        ``workflow_test.not_found``)."""
        self._admit(ctx)
        await self._gate(ctx, READ, workflow_id)
        test_row: uuid.UUID | None = None
        if test_id is not None:
            test_row = (await self._owned_test(ctx, workflow_id, test_id)).id
        after = _keyset(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = await self._workflows._load(conn, workflow_id)
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_RESULT_COLUMNS} FROM {SCHEMA}.workflow_test_results "
                        "WHERE workflow_id = :w AND passed IS NOT NULL "
                        "AND (CAST(:test AS uuid) IS NULL OR test_id = :test) "
                        "AND (CAST(:at AS timestamptz) IS NULL OR (completed_at, id) < "
                        "(CAST(:at AS timestamptz), CAST(:id AS uuid))) "
                        "ORDER BY completed_at DESC, id DESC LIMIT :limit"
                    ),
                    {
                        "w": row.id,
                        "test": test_row,
                        "at": None if after is None else after[0],
                        "id": None if after is None else after[1],
                        "limit": params.limit + 1,
                    },
                )
            ).all()
        page = rows[: params.limit]
        cursor = (
            encode_cursor({"at": page[-1].completed_at.isoformat(), "id": str(page[-1].id)}, ctx)
            if len(rows) > params.limit and page
            else None
        )
        return WorkflowTestResultPage(items=[_result(r) for r in page], next_cursor=cursor)


async def insert_test_run(
    conn: AsyncConnection, ctx: TenantContext, workflow: Any, snapshot_id: str, operation: str
) -> uuid.UUID:
    """A running ``workflow_test_runs`` row for one test run about to start, its digest the
    frozen draft row's (OpenAgenticFramework#628) and its output steps' ids, which the run-end
    job asks M9 about (OpenAgenticFramework#649). The run id follows once M9 answers."""
    graph = _graph(workflow)
    row = (
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.workflow_test_runs (tenant_id, workflow_id, "
                "test_snapshot_id, tested_digest, started_by_operation, output_nodes) "
                "VALUES (:t, :w, :snap, :d, :op, :outputs) RETURNING id"
            ),
            {
                "t": _ten(ctx),
                "w": workflow.id,
                "snap": to_uuid(snapshot_id, "wfs"),
                "d": tested_digest(graph, _settings(workflow)),
                "op": operation,
                "outputs": output_node_ids(graph),
            },
        )
    ).one()
    record: uuid.UUID = row.id
    return record


def output_node_ids(graph: WorkflowGraph) -> list[str]:
    """The ids of the graph's output steps, kind group ``output`` (M08 #649 point 2.1), in node
    order, each once."""
    return list(
        dict.fromkeys(n.id for n in graph.nodes if n.kind.slug.split(".", 1)[0] == "output")
    )


async def name_test_run(conn: AsyncConnection, record: uuid.UUID, run_id: str) -> None:
    """The started run's id on its row. A run M9 answered again for the same idempotency key
    already has its row, so this one is dropped instead of naming the run twice. Two requests
    naming the same run are serialised on an advisory lock on it first, so the check and the
    update cannot interleave."""
    await conn.execute(
        text(
            "SELECT pg_advisory_xact_lock(hashtextextended('oaf.workflow_test_run:' || "
            "current_setting('app.tenant_id') || ':' || :run, 0))"
        ),
        {"run": run_id},
    )
    await conn.execute(
        text(
            f"UPDATE {SCHEMA}.workflow_test_runs SET run_id = :run WHERE id = :id "
            f"AND run_id IS NULL AND NOT EXISTS (SELECT 1 FROM {SCHEMA}.workflow_test_runs "
            "WHERE run_id = :run)"
        ),
        {"id": record, "run": run_id},
    )
    await conn.execute(
        text(f"DELETE FROM {SCHEMA}.workflow_test_runs WHERE id = :id AND run_id IS NULL"),
        {"id": record},
    )


async def drop_test_runs(engine: Any, ctx: TenantContext, records: list[uuid.UUID]) -> None:
    """The rows of runs that were never started: nothing ran, so nothing is recorded."""
    if not records:
        return
    async with scoped_transaction(engine, ctx) as conn:
        await conn.execute(
            text(
                f"DELETE FROM {SCHEMA}.workflow_test_runs WHERE id = ANY(:ids) AND run_id IS NULL"
            ),
            {"ids": records},
        )


def _agent_target(agent_id: str) -> Target:
    return Target(ref=TargetRef(kind="agent", id=agent_id))
