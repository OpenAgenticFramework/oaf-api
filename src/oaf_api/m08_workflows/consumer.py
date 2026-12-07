# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's ``run.run.*`` event job: a workflow test run's outcome (contract M08 section 4
*Consumed*; oaf-api#60). The pattern is M6's agent-test event job (oaf-api#51).

When M9 reports that a test run of a workflow ended (``run.run.succeeded``, ``.failed``,
``.cancelled``, ``.timed_out``), ``WorkflowTestRunEnded`` reads the run from M9 (``get_run``,
under the event's ``job`` credential) and ``record_workflow_test_run`` records its outcome. It
writes **only** ``workflow_test_results`` and ``outbox`` (section 1, C5), and the application
login cannot write an outcome at all (``0002_workflow_tests``):

* every result row of the run's **snapshot** is locked, in id order (the application locks them in
  the same order when a start fails), so of two runs of one snapshot ending at once the second
  sees the first's outcome;
* the run's own pending rows are evaluated against **the case and node each carries** -- as they
  were when the snapshot was frozen, never a later edit -- with the kernel's ``evaluate``: against
  the run's output, or against ``{"items": [...]}`` of the named node (``M09.get_step_items``);
* a run that did not succeed fails its tests outright (``run.run.<status>``): there is no output
  to judge; a node whose items cannot be read fails its tests with the refusal's code. A
  reviewer-agent assertion has no reviewer run here, so ``evaluate`` fails it as
  ``testformat.reviewer_unavailable``: **nothing unavailable is ever a pass**;
* each row gets ``passed``, ``failures`` and ``completed_at`` once (an outcome already recorded is
  left as it is, so a retried job records nothing twice);
* when the last pending row of the snapshot is recorded, ``workflows.test_run.completed``
  (``workflow_id``, ``passed``, ``failed`` over the snapshot's rows) is written in the same
  transaction (R10): one event per ``runWorkflowTests`` call, as the kernel's fake emits it;
* **a run that ended before its starter wrote its run id** finds no row of its own while the
  snapshot still has a pending row with no run id: the job raises ``RunNotStartedYet`` and is
  retried, rather than finishing with nothing recorded.

**Wiring.** As M6's: the job learns which run ended from M9's reader (oaf-orchestrator#88 adds the
run id and kind to ``run.run.*`` events, ``0003u``), and the worker subscribes it when
``OrchestratorEventSource.run_ids`` is true (OpenAgenticFramework#76).
"""

import json
import uuid
from collections import Counter
from collections.abc import Mapping
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m09_orchestrator import Run
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.testformat import RunOutput, TestCase, evaluate
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

__all__ = [
    "EVENT_TEST_RUN_COMPLETED",
    "RUN_ENDED",
    "RunNotStartedYet",
    "StepItems",
    "WorkflowTestRunEnded",
    "record_workflow_test_run",
]

SCHEMA = "m08_workflows"
EVENT_TEST_RUN_COMPLETED = "workflows.test_run.completed"
#: The four M9 events that end a run (section 4 *Consumed*).
RUN_ENDED = frozenset(
    {"run.run.succeeded", "run.run.failed", "run.run.cancelled", "run.run.timed_out"}
)
_ENDED = ("succeeded", "failed", "cancelled", "timed_out")


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class RunNotStartedYet(Exception):
    """The run ended before its starter wrote the run id on its pending row: retry the job."""


class StepItems(Protocol):
    """``M09.get_step_items``: a node's output items in a past run."""

    async def get_step_items(
        self, ctx: TenantContext, run_id: str, node_id: str, item_index: int | None
    ) -> list[Any]: ...


async def _node_items(
    ctx: TenantContext, run: Run, nodes: set[str], items: StepItems | None
) -> dict[str, list[Any] | str]:
    """Each named node's items, or the code that refused them. Read before any row is locked:
    a call to another service is never made holding this module's rows."""
    found: dict[str, list[Any] | str] = {}
    for node_id in sorted(nodes):
        if items is None:
            found[node_id] = "platform.unavailable"
            continue
        try:
            found[node_id] = [
                i.model_dump(mode="json") if hasattr(i, "model_dump") else i
                for i in await items.get_step_items(ctx, run.id, node_id, None)
            ]
        except ApiError as exc:
            found[node_id] = exc.code
    return found


async def record_workflow_test_run(
    engine: AsyncEngine, ctx: TenantContext, run: Run, items: StepItems | None = None
) -> int:
    """Record the outcome of ``run`` for every test it ran; the number of outcomes recorded.

    Refused (``auth.credential_kind_not_accepted``) for any credential but the event job's.
    Not an ended test run of a workflow on a snapshot, or an ad-hoc ``startWorkflowTestRun``, or
    an outcome already recorded: nothing is written, 0."""
    if ctx.credential != "job":
        raise ApiError("auth.credential_kind_not_accepted", status=403)
    snapshot = run.definition.test_snapshot_id
    if (
        not run.test
        or run.definition.kind != "workflow"
        or snapshot is None
        or run.status not in _ENDED
    ):
        return 0
    try:
        snapshot_uuid = to_uuid(snapshot, "wfs")
    except ApiError:
        return 0
    nodes: set[str] = set()
    outputs: list[str] | None = None
    if run.status == "succeeded":
        async with scoped_transaction(engine, ctx) as conn:
            outputs = (
                await conn.execute(
                    text(
                        f"SELECT output_nodes FROM {SCHEMA}.workflow_test_runs "
                        "WHERE test_snapshot_id = :snap AND run_id = :run"
                    ),
                    {"snap": snapshot_uuid, "run": run.id},
                )
            ).scalar()
            nodes = {
                str(r.node_id)
                for r in await conn.execute(
                    text(
                        f"SELECT node_id FROM {SCHEMA}.workflow_test_results "
                        "WHERE test_snapshot_id = :snap AND run_id = :run AND passed IS NULL "
                        "AND node_id IS NOT NULL"
                    ),
                    {"snap": snapshot_uuid, "run": run.id},
                )
            }
    node_items = await _node_items(ctx, run, nodes, items)
    # Asked of M9 before any row is locked, as the node items are (OpenAgenticFramework#649).
    reached = None if not outputs else await _an_output_ran(ctx, run, outputs, items)
    async with scoped_transaction(engine, ctx) as conn:
        rows = (
            await conn.execute(
                text(
                    f"SELECT id, tenant_id, workflow_id, run_id, passed, test_case, node_id "
                    f"FROM {SCHEMA}.workflow_test_results WHERE test_snapshot_id = :snap "
                    "ORDER BY id FOR UPDATE"
                ),
                {"snap": snapshot_uuid},
            )
        ).all()
        if not any(r.run_id == run.id for r in rows) and any(
            r.run_id is None and r.passed is None for r in rows
        ):
            raise RunNotStartedYet
        record = await _test_run_record(conn, snapshot_uuid, run.id)
        pending = [r for r in rows if r.run_id == run.id and r.passed is None]
        outcomes: dict[uuid.UUID, bool] = {}
        for row in pending:
            case = TestCase.model_validate(row.test_case)
            passed, failures = await _judge(run, case, row, node_items)
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.workflow_test_results SET passed = :p, "
                    "failures = CAST(:f AS jsonb), completed_at = now() "
                    "WHERE id = :id AND passed IS NULL"
                ),
                {"id": row.id, "p": passed, "f": _json(failures)},
            )
            outcomes[row.id] = passed
        if record is not None:
            await _finish_test_run(conn, record, run, outcomes, reached)
        still_pending = any(r.passed is None and r.id not in outcomes for r in rows)
        if pending and rows and not still_pending:
            tally: Counter[bool] = Counter(outcomes.get(r.id, r.passed) for r in rows)
            first = rows[0]
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.outbox (tenant_id, type, actor_kind, actor_id, "
                    "payload) VALUES (:t, :type, :kind, :actor, CAST(:payload AS jsonb))"
                ),
                {
                    "t": first.tenant_id,
                    "type": EVENT_TEST_RUN_COMPLETED,
                    "kind": ctx.actor.kind,
                    "actor": ctx.actor.id,
                    "payload": _json(
                        {
                            "workflow_id": from_uuid(first.workflow_id, "wf"),
                            "passed": tally[True],
                            "failed": tally[False],
                        }
                    ),
                },
            )
    return len(pending)


async def _an_output_ran(
    ctx: TenantContext, run: Run, outputs: list[str], items: StepItems | None
) -> bool:
    """Whether any of the run's output steps ran (M08 *Amendments (2026-11-28,
    OpenAgenticFramework#649)* point 2.3): M9 answered its items (an empty list included), or
    refused them only because they are stored by reference. ``run.step_not_found`` did not run,
    and a summary-only run (``run.data_not_kept``) shows nothing ran: nothing unavailable is ever
    a pass. Any other refusal is raised, so the job is retried and the row stays running."""
    if items is None:
        return False
    for node_id in outputs:
        try:
            await items.get_step_items(ctx, run.id, node_id, None)
        except ApiError as exc:
            if exc.code in ("run.step_not_found", "run.data_not_kept"):
                continue
            if exc.code == "request.validation" and exc.details.get("reason") == (
                "items_by_reference"
            ):
                return True
            raise
        return True
    return False


async def _test_run_record(conn: Any, snapshot: uuid.UUID, run_id: str) -> Any:
    """The run's ``workflow_test_runs`` row (OpenAgenticFramework#628), taken ``FOR UPDATE``:
    its ``id`` and ``output_nodes``. A run that ended before its starter named it on its row
    finds none while the snapshot still has an unnamed running row: ``RunNotStartedYet``,
    retried, as for a result row."""
    rows = (
        await conn.execute(
            text(
                f"SELECT id, run_id, output_nodes FROM {SCHEMA}.workflow_test_runs "
                "WHERE test_snapshot_id = :snap AND outcome = 'running' ORDER BY id FOR UPDATE"
            ),
            {"snap": snapshot},
        )
    ).all()
    for row in rows:
        if row.run_id == run_id:
            return row
    if any(r.run_id is None for r in rows):
        raise RunNotStartedYet
    return None


async def _finish_test_run(
    conn: Any, record: Any, run: Run, outcomes: Mapping[uuid.UUID, bool], reached: bool | None
) -> None:
    """Finish the row once: a succeeded run is ``passed`` (for saved tests, only when every
    test it ran passed) when one of its output steps ran, else ``no_output``
    (OpenAgenticFramework#649; a workflow with no output step, and a row from before that,
    ``output_nodes`` empty or NULL, are not asked); a
    failed or timed-out one ``failed``, a cancelled one ``cancelled``. A row already finished is
    left as it is, so a redelivered event changes nothing."""
    if run.status == "succeeded":
        outcome = "passed" if all(outcomes.values()) else "failed"
        if outcome == "passed" and record.output_nodes:
            if reached is None:
                # The row was named after the unlocked read: ask M9 on the retry.
                raise RunNotStartedYet
            outcome = "passed" if reached else "no_output"
    elif run.status == "cancelled":
        outcome = "cancelled"
    else:
        outcome = "failed"
    await conn.execute(
        text(
            # The wall clock, not the transaction's start: a job that waited on publish's lock
            # finishes after the one that did not, and "latest" must say so.
            f"UPDATE {SCHEMA}.workflow_test_runs SET outcome = :o, finished_at = clock_timestamp() "
            "WHERE id = :id AND outcome = 'running'"
        ),
        {"id": record.id, "o": outcome},
    )


async def _judge(
    run: Run, case: TestCase, row: Any, node_items: Mapping[str, list[Any] | str]
) -> tuple[bool, list[str]]:
    """One pending row's verdict and its failure keys."""
    if run.status != "succeeded" or run.output is None:
        return False, [f"run.run.{run.status}"]
    data: dict[str, Any] = dict(run.output)
    if row.node_id is not None:
        found = node_items.get(row.node_id, "platform.unavailable")
        if isinstance(found, str):
            return False, [found]
        data = {"items": found}
    outcome = await evaluate(case, RunOutput(data=data))
    return outcome.passed, [str(d.reason_key) for d in outcome.details if not d.passed]


class RunReader(Protocol):
    """``M09.get_run`` and ``M09.get_step_items`` as the job reaches them: oaf-orchestrator's
    internal listener, under the job's own credential."""

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run: ...

    async def get_step_items(
        self, ctx: TenantContext, run_id: str, node_id: str, item_index: int | None
    ) -> list[Any]: ...


class JobSubjects(Protocol):
    """The worker's record of which run a job's event is about (``EventCursors``)."""

    async def job_subject(self, conn: Any, job: uuid.UUID) -> str | None: ...


class WorkflowTestRunEnded:
    """The handler of the four run-end events for consumer ``m08``: the run the event names, read
    from M9, recorded. ``engine`` is the event worker's login; everything runs under the job's
    credential."""

    def __init__(self, engine: AsyncEngine, subjects: JobSubjects, runs: RunReader) -> None:
        self._engine = engine
        self._subjects = subjects
        self._runs = runs

    async def __call__(self, ctx: TenantContext, event_id: uuid.UUID) -> int:
        del event_id  # the run is the job's subject, recorded when the job was queued
        if ctx.credential != "job":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        async with scoped_transaction(self._engine, ctx) as conn:
            run_id = await self._subjects.job_subject(conn, to_uuid(ctx.actor.id, "job"))
        if run_id is None:
            return 0  # an event that names no run: done, not retried
        run = await self._runs.get_run(ctx, run_id)
        return await record_workflow_test_run(self._engine, ctx, run, self._runs)
