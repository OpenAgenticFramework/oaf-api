# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Agent test runs end to end (oaf-api#51): the cases graded are the snapshot's revision's, the
pending row exists before its run does, the run-end job is wired into the event worker behind M9's
run-id source, and a test snapshot's retention is released at its run's end through the one
definer the C5 exception allows.

M9 is in memory (``FakeM9``); everything else is the real M6 and M1 on a migrated database, and
the job runs as the event worker's login under a real ``job`` credential."""

import uuid
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m09_orchestrator import Run, StartRunRequest
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testformat import Contains
from pydantic import SecretStr
from sqlalchemy import text

from oaf_api.events.dispatch import agent_tests
from oaf_api.events.reader import OutboxReader
from oaf_api.events.worker import JobRunner, Worker, build_worker
from oaf_api.m06_agents.events import RunNotStartedYet, TestRunEnded, record_test_run
from oaf_api.m06_agents.service import PostgresAgents
from oaf_api.m06_agents.types import (
    AgentDraftChange,
    AgentModelChoice,
    CreateAgentTestRequest,
    EngineChoice,
    RunAgentTestsRequest,
    StartAgentTestRunRequest,
)
from oaf_api.m09_orchestrator.events import OrchestratorEventSource
from oaf_api.m13_observability.consumers import EventCursors
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER, RealAgentsHarness


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def _draft(harness: RealAgentsHarness, ctx: TenantContext, **fields: Any) -> str:
    agent = await harness.service.create_agent(ctx, "A", None)
    await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="answer yes",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
            **fields,
        ),
    )
    return agent.id


def _says(text_: str) -> CreateAgentTestRequest:
    return CreateAgentTestRequest(
        input={"message": "hi"}, assertions=[Contains(path="answer", text=text_)]
    )


async def _published_child(harness: RealAgentsHarness, ctx: TenantContext) -> str:
    child = await _draft(harness, ctx)
    revision = (await harness.service.get_agent(ctx, child)).revision
    await harness.service.publish_agent(ctx, child, revision)
    return child


def _references(harness: RealAgentsHarness, snapshot: str) -> int:
    row = harness.su.execute(
        "SELECT count(*) FROM m06_agents.version_references "
        "WHERE referrer_kind = 'test_snapshot' AND referrer_id = %s",
        (snapshot,),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _rows(harness: RealAgentsHarness, snapshot: str) -> list[tuple[Any, ...]]:
    return [
        tuple(r)
        for r in harness.su.execute(
            "SELECT run_id, passed FROM m06_agents.agent_test_results WHERE snapshot_id = %s "
            "ORDER BY created_at, id",
            (snapshot,),
        ).fetchall()
    ]


# ------------------------------------------------------------------ the cases are the snapshot's


async def test_a_case_edited_while_freezing_is_graded_at_the_snapshots_revision(
    harness: RealAgentsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A test edit that lands between the draft's first read and the snapshot's locked re-read
    moves the revision, so the snapshot is taken at the new revision; the case graded must be the
    one of that same revision, not the one read before the freeze."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    test = await harness.tests.create_test(ctx, agent, _says("yes"))
    real = PostgresAgents._resolve
    edited: list[bool] = []

    async def editing(self: PostgresAgents, ctx_: TenantContext, row: Any) -> Any:
        resolved = await real(self, ctx_, row)
        if not edited:
            # A test write committed mid-freeze: the case changes and the revision moves.
            harness.su.execute(
                "UPDATE m06_agents.agent_tests SET test_case = jsonb_set(test_case, "
                "'{assertions,0,text}', '\"no\"') WHERE id = %s",
                (to_uuid(test.id, "atst"),),
            )
            harness.su.execute(
                "UPDATE m06_agents.agents SET draft_revision = draft_revision + 1 WHERE id = %s",
                (to_uuid(agent, "agt"),),
            )
            harness.su.commit()
            edited.append(True)
        return resolved

    monkeypatch.setattr(PostgresAgents, "_resolve", editing)
    started = await harness.tests.run_tests(ctx, agent, RunAgentTestsRequest())
    revision = (await harness.service.get_agent(ctx, agent)).revision
    assert edited and started.draft_revision == revision
    assert await harness.end_test_run("t1", started.runs[0].run_id, output={"answer": "no"}) == 1
    [result] = (await harness.tests.list_results(ctx, agent, PageParams())).items
    assert (result.status, result.draft_revision) == ("passed", revision)


# ------------------------------------------------------------------ the row before the run


class _FastM9:
    """M9 whose run ends, and whose run-end job runs, before ``start_run`` has answered."""

    def __init__(self, harness: RealAgentsHarness) -> None:
        self._h = harness
        self.seen_rows: list[list[tuple[Any, ...]]] = []
        self.early: list[str] = []

    async def start_run(self, ctx: TenantContext, request: StartRunRequest) -> Run:
        run = await self._h.m9.start_run(ctx, request)
        snapshot = request.definition.test_snapshot_id
        assert snapshot is not None
        self.seen_rows.append(_rows(self._h, snapshot))
        ended = self._h.m9.end(run.id, output={"answer": "yes"})
        job = await self._h.context("t1", "job")
        try:
            await record_test_run(self._h.worker, job, ended)
        except RunNotStartedYet:
            self.early.append("retry")
        else:
            self.early.append("done")
        return run

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run:
        return await self._h.m9.get_run(ctx, run_id)


async def test_a_run_that_ends_before_start_answers_still_has_its_row(
    harness: RealAgentsHarness,
) -> None:
    """The pending row is committed before ``start_run`` is called, so a run-end job that runs
    before the starter has the run id is retried rather than finishing with nothing recorded,
    and the retry records the outcome."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    await harness.tests.create_test(ctx, agent, _says("yes"))
    fast = _FastM9(harness)
    harness.tests.use_runs(fast)
    started = await harness.tests.run_tests(ctx, agent, RunAgentTestsRequest())
    assert fast.seen_rows == [[(None, None)]]  # committed, pending, no run id yet
    assert fast.early == ["retry"]
    run = harness.m9.runs[started.runs[0].run_id]
    job = await harness.context("t1", "job")
    assert await record_test_run(harness.worker, job, run) == 1
    [result] = (await harness.tests.list_results(ctx, agent, PageParams())).items
    assert (result.status, result.run_id) == ("passed", run.id)


class _RefusingM9:
    def __init__(self, harness: RealAgentsHarness, fail_from: int) -> None:
        self._h = harness
        self._left = fail_from

    async def start_run(self, ctx: TenantContext, request: StartRunRequest) -> Run:
        if self._left == 0:
            raise ApiError("platform.unavailable", status=503)
        self._left -= 1
        return await self._h.m9.start_run(ctx, request)

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run:
        return await self._h.m9.get_run(ctx, run_id)


async def test_a_start_that_fails_marks_its_row_failed_and_releases_the_snapshot(
    harness: RealAgentsHarness,
) -> None:
    """A test whose run could not be started is a failed outcome with no run (never pending for
    good, never a pass). With every start refused, nothing is left to release the snapshot at a
    run's end, so the start's failure releases it."""
    ctx = await harness.context("t1", "session", "builder")
    child = await _published_child(harness, ctx)
    agent = await _draft(harness, ctx, child_agents=[child])
    test = await harness.tests.create_test(ctx, agent, _says("yes"))
    harness.tests.use_runs(_RefusingM9(harness, fail_from=0))
    assert await _code(harness.tests.run_tests(ctx, agent, RunAgentTestsRequest())) == (
        "platform.unavailable"
    )
    [result] = (await harness.tests.list_results(ctx, agent, PageParams())).items
    assert (result.status, result.run_id, result.test_id) == ("failed", None, test.id)
    snapshot = harness.su.execute(
        "SELECT snapshot_id FROM m06_agents.agent_test_results"
    ).fetchone()
    assert snapshot is not None and _references(harness, snapshot[0]) == 0
    await harness.service.delete_agent(ctx, child)  # nothing retains it any more


async def test_a_row_with_no_run_can_never_pass(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    await harness.tests.create_test(ctx, agent, _says("yes"))
    harness.tests.use_runs(_RefusingM9(harness, fail_from=0))
    await _code(harness.tests.run_tests(ctx, agent, RunAgentTestsRequest()))
    with pytest.raises(Exception, match="agent_test_results_run_check"):
        harness.su.execute("UPDATE m06_agents.agent_test_results SET passed = true")
    harness.su.rollback()


# ------------------------------------------------------------------ release at the run's end


async def test_a_saved_test_runs_snapshot_is_released_with_its_last_run(
    harness: RealAgentsHarness,
) -> None:
    """One snapshot serves every test of a ``runAgentTests`` call: the first run to end must not
    release what the others still resolve, and the last one releases it."""
    ctx = await harness.context("t1", "session", "builder")
    child = await _published_child(harness, ctx)
    agent = await _draft(harness, ctx, child_agents=[child])
    await harness.tests.create_test(ctx, agent, _says("yes"))
    await harness.tests.create_test(ctx, agent, _says("yes"))
    started = await harness.tests.run_tests(ctx, agent, RunAgentTestsRequest())
    assert _references(harness, started.snapshot_id) == 1
    first, second = (e.run_id for e in started.runs)
    await harness.end_test_run("t1", first, output={"answer": "yes"})
    assert _references(harness, started.snapshot_id) == 1
    assert await _code(harness.service.delete_agent(ctx, child)) == "agent.referenced"
    await harness.end_test_run("t1", second, status="failed")
    assert _references(harness, started.snapshot_id) == 0
    await harness.service.delete_agent(ctx, child)


async def test_an_ad_hoc_test_runs_snapshot_is_released_at_its_end(
    harness: RealAgentsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    child = await _published_child(harness, ctx)
    agent = await _draft(harness, ctx, child_agents=[child])
    run_id = await harness.tests.start_test_run(
        ctx, agent, StartAgentTestRunRequest(input={"message": "hi"})
    )
    snapshot = harness.m9.runs[run_id].definition.test_snapshot_id
    assert snapshot is not None and _references(harness, snapshot) == 1
    assert await harness.end_test_run("t1", run_id, output={"answer": "yes"}) == 0
    assert _references(harness, snapshot) == 0


async def test_an_ad_hoc_run_that_could_not_start_releases_its_snapshot(
    harness: RealAgentsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    child = await _published_child(harness, ctx)
    agent = await _draft(harness, ctx, child_agents=[child])
    harness.tests.use_runs(_RefusingM9(harness, fail_from=0))
    assert await _code(
        harness.tests.start_test_run(ctx, agent, StartAgentTestRunRequest(input={}))
    ) == ("platform.unavailable")
    assert harness.su.execute(
        "SELECT count(*) FROM m06_agents.version_references WHERE referrer_kind = 'test_snapshot'"
    ).fetchone() == (0,)


# ------------------------------------------------------------------ the release definer


async def _call_release(harness: RealAgentsHarness, ctx: TenantContext, snapshot: str) -> int:
    async with scoped_transaction(harness.worker, ctx) as conn:
        released = await conn.execute(
            text("SELECT m06_agents.release_test_snapshot_references(:s)"),
            {"s": to_uuid(snapshot, "snap")},
        )
        return int(released.scalar_one())


async def test_the_release_definer_lets_go_only_of_the_callers_own_snapshot(
    harness: RealAgentsHarness,
) -> None:
    """Under another tenant's job credential the definer finds no snapshot and releases nothing;
    under the snapshot's own tenant's it releases that snapshot's references and nothing else
    (a second snapshot's, and the published version's, stay)."""
    ctx = await harness.context("t1", "session", "builder")
    child = await _published_child(harness, ctx)
    agent = await _draft(harness, ctx, child_agents=[child])
    mine = await harness.service.freeze_draft_for_test(ctx, agent)
    kept = await harness.service.freeze_draft_for_test(ctx, agent)
    stranger = await harness.context("t2", "job")
    assert await _call_release(harness, stranger, mine) == 0
    assert _references(harness, mine) == 1
    own = await harness.context("t1", "job")
    assert await _call_release(harness, own, mine) == 1
    assert (_references(harness, mine), _references(harness, kept)) == (0, 1)


async def test_the_release_definer_waits_for_every_pending_row(
    harness: RealAgentsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    child = await _published_child(harness, ctx)
    agent = await _draft(harness, ctx, child_agents=[child])
    await harness.tests.create_test(ctx, agent, _says("yes"))
    started = await harness.tests.run_tests(ctx, agent, RunAgentTestsRequest())
    job = await harness.context("t1", "job")
    assert await _call_release(harness, job, started.snapshot_id) == 0
    assert _references(harness, started.snapshot_id) == 1


async def test_the_release_definer_needs_a_tenant_and_the_worker_login(
    harness: RealAgentsHarness,
) -> None:
    """No credential in scope is refused; the application login cannot execute it at all."""
    with pytest.raises(Exception, match="no derived tenant"):
        async with harness.worker.begin() as conn:
            await conn.execute(
                text("SELECT m06_agents.release_test_snapshot_references(:s)"),
                {"s": uuid.uuid4()},
            )
    grantees = {
        r[0]
        for r in harness.su.execute(
            "SELECT grantee FROM information_schema.routine_privileges "
            "WHERE routine_schema = 'm06_agents' "
            "AND routine_name = 'release_test_snapshot_references' AND privilege_type = 'EXECUTE'"
        ).fetchall()
    }
    assert grantees == {"oaf_worker", "oaf_purge"}  # the owner holds it implicitly


# ------------------------------------------------------------------ wired into the event worker


class _RunIdSource:
    """M9's reader as oaf-orchestrator#88 shapes it -- ``(xact, event_id, event_type,
    subject_id, run_id, run_kind)`` -- planted, so a test chooses the rows it reads. Each
    event is a real row of M13's outbox in the run's tenant, so the job is queued by a real A77
    and runs under a real job credential of that tenant."""

    name = OrchestratorEventSource.name
    run_ids = True

    def __init__(self, harness: RealAgentsHarness, tenant: str) -> None:
        self._h = harness
        self._tenant = to_uuid(harness.m01.tenant(tenant), "ten")
        self._rows: list[tuple[Any, ...]] = []

    def plant(self, event_type: str, run_id: str | None, kind: str | None) -> None:
        row = self._h.su.execute(
            "INSERT INTO m13_observability.outbox (tenant_id, type, actor_kind, actor_id, payload) "
            "VALUES (%s, 'observability.planted.event', 'system', 'planted', '{}') RETURNING id",
            (self._tenant,),
        ).fetchone()
        self._h.su.commit()
        assert row is not None
        self._rows.append((len(self._rows) + 1, row[0], event_type, None, run_id, kind))

    async def read(self, conn: Any, after: int, limit: int) -> list[tuple[Any, ...]]:
        return [r for r in self._rows if r[0] > after][:limit]

    async def enqueue(self, conn: Any, event_id: uuid.UUID, consumer: str) -> uuid.UUID:
        job = await conn.execute(
            text("SELECT m13_observability.enqueue_event_job(:e, :c)"),
            {"e": event_id, "c": consumer},
        )
        return uuid.UUID(str(job.scalar_one()))


def _m06_worker(harness: RealAgentsHarness, source: _RunIdSource) -> Worker:
    cursors = EventCursors()
    dispatch = agent_tests(TestRunEnded(harness.worker, cursors, harness.m9))
    return Worker(
        OutboxReader(harness.worker, {source.name: source}, cursors),
        JobRunner(harness.worker, dispatch, cursors),
        dispatch,
    )


async def test_the_worker_records_an_agent_test_run_from_m9s_run_end_event(
    harness: RealAgentsHarness,
) -> None:
    """A ``run.run.succeeded`` naming an agent's run id queues one ``m06`` job, which reads the
    run from M9 under its job credential, records the outcome and releases the snapshot. A
    workflow's run end and an event with no run id queue nothing."""
    ctx = await harness.context("t1", "session", "builder")
    child = await _published_child(harness, ctx)
    agent = await _draft(harness, ctx, child_agents=[child])
    await harness.tests.create_test(ctx, agent, _says("yes"))
    started = await harness.tests.run_tests(ctx, agent, RunAgentTestsRequest())
    run_id = started.runs[0].run_id
    harness.m9.end(run_id, output={"answer": "yes"})
    source = _RunIdSource(harness, "t1")
    source.plant("run.run.succeeded", "run_" + "c" * 32, "workflow")
    source.plant("run.run.failed", None, None)
    source.plant("run.run.succeeded", run_id, "agent")
    worker = _m06_worker(harness, source)
    assert await worker.drain() == 1
    [result] = (await harness.tests.list_results(ctx, agent, PageParams())).items
    assert (result.status, result.run_id) == ("passed", run_id)
    assert _references(harness, started.snapshot_id) == 0
    jobs = harness.su.execute(
        "SELECT consumer, state FROM oaf.jobs WHERE kind = 'event' AND consumer = 'm06'"
    ).fetchall()
    assert [tuple(j) for j in jobs] == [("m06", "done")]


async def test_the_run_end_consumer_is_wired_only_behind_a_run_id_source(
    harness: RealAgentsHarness,
) -> None:
    """The production worker subscribes M6's consumer to M9 only when M9's source returns run ids
    (oaf-orchestrator#88). The production source does (``0003u``; OpenAgenticFramework#76, where
    a source that did not left every saved test pending), and a source that does not leaves the
    consumer unsubscribed."""

    class _NoRunIds:
        name = OrchestratorEventSource.name
        run_ids = False

        async def read(self, conn: Any, after: int, limit: int) -> list[tuple[Any, ...]]:
            return []

        async def enqueue(self, conn: Any, event_id: uuid.UUID, consumer: str) -> uuid.UUID:
            raise AssertionError("nothing to enqueue")

    assert OrchestratorEventSource.run_ids is True
    token = SecretStr("worker-token-0123456789abcdef0123456789")
    url = "http://api-internal.test:9000"
    plain, clients = build_worker(
        harness.worker, token, url, extra_sources=[_NoRunIds()], runs=harness.m9
    )
    wired, more = build_worker(harness.worker, token, url, runs=harness.m9)
    try:
        assert {d.consumer for d in plain.dispatches} == {"m13"}
        assert {d.consumer for d in wired.dispatches} == {"m13", "m06", "m15"}
        [m06] = [d for d in wired.dispatches if d.consumer == "m06"]
        assert {(s.emitter, s.needs_subject) for s in m06.subscriptions} == {
            ("m09_orchestrator", True)
        }
    finally:
        for client in (*clients, *more):
            await client.aclose()
