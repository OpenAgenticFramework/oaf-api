# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's ``run.run.*`` event job: a test run's outcome and its snapshot's release (contract M06
section 4 *Consumed*; oaf-api#51), and a knowledge set its ingestion run left unfinished
(oaf-api#49).

When M9 reports that a test run of an agent ended (``run.run.succeeded``, ``.failed``,
``.cancelled``, ``.timed_out``), ``TestRunEnded`` reads the run from M9 (``get_run``, under the
event's ``job`` credential) and ``record_test_run`` records its outcome. It writes **only**
``agent_test_results`` and ``outbox`` (C5; ``knowledge_sets`` is the ingestion half, oaf-api#49),
plus the one release definer the C5 exception allows:

* every result row of the run's **snapshot** is locked, in id order (the application locks them in
  the same order when a start fails), so of two runs of one snapshot ending at once the second
  sees the first's outcome;
* the run's own pending rows are evaluated against **the test case each carries** -- the case as
  it was when the snapshot was frozen, never a later edit -- with the kernel's ``evaluate``;
* a run that did not succeed fails every assertion's test outright: there is no output to judge;
* a reviewer-agent assertion has no reviewer run here, so ``evaluate`` fails it as
  ``testformat.reviewer_unavailable``: **an unavailable reviewer is a failure, never a pass**;
* each row gets ``passed``, ``details`` and ``completed_at`` once (an outcome already recorded is
  left as it is, so a retried job records nothing twice), and ``agents.test_run.completed``
  (``agent_id``, ``passed``, ``failed``) is written in the same transaction (R10);
* **a run that ended before its starter wrote its run id** finds no row of its own while the
  snapshot still has a pending row with no run id: the job raises ``RunNotStartedYet`` and is
  retried, rather than finishing with nothing recorded;
* then ``release_test_snapshot_references`` lets go of the snapshot's child versions, which it
  does only once no row of the snapshot is pending: a saved run releases with the last of its
  snapshot's runs, an ad-hoc run (no rows) at once.

**An ingestion run that ended without completing its set fails it** (``fail_unfinished_ingestion``;
ADR 0005 rule 7). A ``knowledge_ingestion`` system run calls ``completeKnowledgeSet`` before it
ends; one that ended any other way -- failed, cancelled, timed out, or "succeeded" without that
call -- would leave its set ``building`` for good, and the draft's knowledge with it. So when it
ends, the set its input names is read ``FOR UPDATE`` and, if it is still building and is this
run's, it is failed (``ingestion_run_<status>``, or ``ingestion_not_completed`` for a run that
succeeded) with ``agents.knowledge_set.failed``, in one transaction. "This run's" is the set
recording this run, or recording **no** run at all while the run's own definition names the set's
agent: ``_start`` holds the set row from before ``start_run`` until the run is recorded, so once
the lock is taken here a set that still records no run is one whose starter died after M9 created
the run -- the one run M9 ever starts for it (the idempotency key is the set's). A set recording
another run, or already finished, is left alone. The job writes ``knowledge_sets`` and ``outbox``
only (C5); the draft's sources are answered by the set's outcome on read.

**Wiring.** The job learns which run ended from M9's reader (oaf-orchestrator#88 adds the run id
and kind to ``run.run.*`` events, ``0003u``) and reads it under a ``job`` credential
(oaf-kernel#208). The worker subscribes this consumer when ``OrchestratorEventSource.run_ids`` is
true, which it is since that source reads the two columns (OpenAgenticFramework#76).
"""

import json
import uuid
from collections import defaultdict
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m09_orchestrator import Run
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.testformat import RunOutput, TestCase, TestOutcome, evaluate
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

__all__ = [
    "EVENT_KNOWLEDGE_SET_FAILED",
    "EVENT_TEST_RUN_COMPLETED",
    "RUN_ENDED",
    "RunNotStartedYet",
    "TestRunEnded",
    "fail_unfinished_ingestion",
    "record_test_run",
]

SCHEMA = "m06_agents"
EVENT_TEST_RUN_COMPLETED = "agents.test_run.completed"
EVENT_KNOWLEDGE_SET_FAILED = "agents.knowledge_set.failed"
#: The reason a set fails when its ingestion run succeeded without completing it.
NOT_COMPLETED = "ingestion_not_completed"
#: The four M9 events that end a run (section 4 *Consumed*).
RUN_ENDED = frozenset(
    {"run.run.succeeded", "run.run.failed", "run.run.cancelled", "run.run.timed_out"}
)


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class RunNotStartedYet(Exception):
    """The run ended before its starter wrote the run id on its pending row: retry the job."""


_RELEASE = text(f"SELECT {SCHEMA}.release_test_snapshot_references(:snap)")


async def record_test_run(engine: AsyncEngine, ctx: TenantContext, run: Run) -> int:
    """Record the outcome of ``run`` for every test it ran, then release its snapshot if nothing
    of it is pending any more; the number of outcomes recorded.

    Not an ended test run of an agent on a snapshot: nothing is written, 0. An ad-hoc
    ``startAgentTestRun`` or an outcome already recorded: no outcome, 0, and the release."""
    snapshot = run.definition.test_snapshot_id
    if (
        not run.test
        or run.definition.kind != "agent"
        or snapshot is None
        or run.status not in ("succeeded", "failed", "cancelled", "timed_out")
    ):
        return 0
    try:
        snapshot_uuid = to_uuid(snapshot, "snap")
    except ApiError:
        return 0
    async with scoped_transaction(engine, ctx) as conn:
        rows = (
            await conn.execute(
                text(
                    f"SELECT id, tenant_id, agent_id, run_id, passed, test_case "
                    f"FROM {SCHEMA}.agent_test_results WHERE snapshot_id = :snap "
                    "ORDER BY id FOR UPDATE"
                ),
                {"snap": snapshot},
            )
        ).all()
        if not any(r.run_id == run.id for r in rows) and any(
            r.run_id is None and r.passed is None for r in rows
        ):
            raise RunNotStartedYet
        pending = [r for r in rows if r.run_id == run.id and r.passed is None]
        counts: dict[Any, list[int]] = defaultdict(lambda: [0, 0])
        for row in pending:
            case = TestCase.model_validate(row.test_case)
            if run.status == "succeeded" and run.output is not None:
                outcome = await evaluate(case, RunOutput(data=run.output))
            else:
                outcome = TestOutcome(passed=False, details=[])
            await conn.execute(
                text(
                    f"UPDATE {SCHEMA}.agent_test_results SET passed = :p, "
                    "details = CAST(:d AS jsonb), completed_at = now() "
                    "WHERE id = :id AND passed IS NULL"
                ),
                {
                    "id": row.id,
                    "p": outcome.passed,
                    "d": _json([d.model_dump(mode="json") for d in outcome.details]),
                },
            )
            counts[(row.tenant_id, row.agent_id)][0 if outcome.passed else 1] += 1
        for (tenant_id, agent_id), (passed, failed) in counts.items():
            await conn.execute(
                text(
                    f"INSERT INTO {SCHEMA}.outbox (tenant_id, type, actor_kind, actor_id, "
                    "payload) VALUES (:t, :type, :kind, :actor, CAST(:payload AS jsonb))"
                ),
                {
                    "t": tenant_id,
                    "type": EVENT_TEST_RUN_COMPLETED,
                    "kind": ctx.actor.kind,
                    "actor": ctx.actor.id,
                    "payload": _json(
                        {
                            "agent_id": from_uuid(agent_id, "agt"),
                            "passed": passed,
                            "failed": failed,
                        }
                    ),
                },
            )
        await conn.execute(_RELEASE, {"snap": snapshot_uuid})
    return len(pending)


def _ingestion_reason(status: str) -> str:
    return NOT_COMPLETED if status == "succeeded" else f"ingestion_run_{status}"


async def fail_unfinished_ingestion(engine: AsyncEngine, ctx: TenantContext, run: Run) -> int:
    """Fail the knowledge set ``run`` was started to build if it ended without completing it;
    1 when a set was failed, else 0 (not an ended ingestion run, or its set is finished or not
    its own)."""
    if (
        run.definition.kind != "system"
        or run.definition.system_task != "knowledge_ingestion"
        or run.status not in ("succeeded", "failed", "cancelled", "timed_out")
    ):
        return 0
    named = (run.input or {}).get("knowledge_set_id")
    try:
        by_input = to_uuid(named, "kset") if isinstance(named, str) else None
        agent = to_uuid(run.definition.id, "agt")
    except ApiError:
        return 0
    async with scoped_transaction(engine, ctx) as conn:
        # By the set the input names, or -- a run whose input is not kept -- by the run recorded.
        where = "id = :k" if by_input is not None else "ingestion_run_id = :r"
        found = (
            await conn.execute(
                text(
                    f"SELECT tenant_id, id, agent_id, status, ingestion_run_id "
                    f"FROM {SCHEMA}.knowledge_sets WHERE {where} FOR UPDATE"
                ),
                {"k": by_input, "r": run.id},
            )
        ).first()
        if found is None or found.status != "building":
            return 0
        recorded = found.ingestion_run_id
        if recorded != run.id and not (recorded is None and found.agent_id == agent):
            return 0
        reason = _ingestion_reason(run.status)
        await conn.execute(
            text(
                f"UPDATE {SCHEMA}.knowledge_sets SET status = 'failed', reason_code = :r, "
                "finished_at = now() WHERE id = :k AND status = 'building'"
            ),
            {"r": reason, "k": found.id},
        )
        await conn.execute(
            text(
                f"INSERT INTO {SCHEMA}.outbox (tenant_id, type, actor_kind, actor_id, "
                "payload) VALUES (:t, :type, :kind, :actor, CAST(:payload AS jsonb))"
            ),
            {
                "t": found.tenant_id,
                "type": EVENT_KNOWLEDGE_SET_FAILED,
                "kind": ctx.actor.kind,
                "actor": ctx.actor.id,
                "payload": _json(
                    {
                        "agent_id": from_uuid(found.agent_id, "agt"),
                        "knowledge_set_id": from_uuid(found.id, "kset"),
                        "reason_code": reason,
                    }
                ),
            },
        )
    return 1


class RunReader(Protocol):
    """``M09.get_run`` as the job reaches it: oaf-orchestrator's internal listener, under the
    job's own credential."""

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run: ...


class JobSubjects(Protocol):
    """The worker's record of which run a job's event is about (``EventCursors``)."""

    async def job_subject(self, conn: Any, job: uuid.UUID) -> str | None: ...


class TestRunEnded:
    """The handler of the four run-end events: the run the event names, read from M9, recorded
    -- a test run's outcome, or an ingestion run's unfinished set failed.

    ``engine`` is the event worker's login; everything runs under the job's credential."""

    __test__ = False  # not a pytest class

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
        if run.definition.kind == "system":
            return await fail_unfinished_ingestion(self._engine, ctx, run)
        return await record_test_run(self._engine, ctx, run)
