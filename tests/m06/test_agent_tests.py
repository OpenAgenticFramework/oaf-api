# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Agent tests over the real M6 (oaf-api#51, phase 3 Task 7b): saved inputs with assertions, test
runs through M9 (in memory, ``FakeM9``), outcomes recorded by the ``run.run.*`` event job as the
event worker's login, publish's check and its audited override.

Every refusal is paired with the same call admitted."""

from typing import Any

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, StartRunRequest
from oaf_kernel.definitions import DefinitionVersionRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testformat import Contains, ExactFields, ReviewerJudges

from oaf_api.m06_agents.types import (
    AgentDraftChange,
    AgentModelChoice,
    CreateAgentTestFromRunRequest,
    CreateAgentTestRequest,
    EngineChoice,
    RunAgentTestsRequest,
    StartAgentTestRunRequest,
    UpdateAgentTestRequest,
)
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER, RealAgentsHarness


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def _draft(harness: RealAgentsHarness, ctx: TenantContext, name: str = "A") -> str:
    agent = await harness.service.create_agent(ctx, name, None)
    await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="answer yes",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
        ),
    )
    return agent.id


def _says(text: str) -> CreateAgentTestRequest:
    return CreateAgentTestRequest(
        input={"message": "hi"}, assertions=[Contains(path="answer", text=text)]
    )


async def _revision(harness: RealAgentsHarness, ctx: TenantContext, agent: str) -> int:
    return (await harness.service.get_agent(ctx, agent)).revision


async def _run_and_record(
    harness: RealAgentsHarness, ctx: TenantContext, agent: str, output: dict[str, Any]
) -> None:
    started = await harness.tests.run_tests(ctx, agent, RunAgentTestsRequest())
    for entry in started.runs:
        await harness.end_test_run("t1", entry.run_id, output=output)


async def _publish(
    harness: RealAgentsHarness, ctx: TenantContext, agent: str, reason: str | None = None
) -> Any:
    return await harness.service.publish_agent(
        ctx, agent, await _revision(harness, ctx, agent), override_reason=reason
    )


# ------------------------------------------------------------------ publish's check (6.8)


async def test_publish_blocked_by_failing_test(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    await harness.tests.create_test(ctx, agent, _says("yes"))
    await _run_and_record(harness, ctx, agent, {"answer": "no"})
    assert await _code(_publish(harness, ctx, agent)) == "agent.tests_failed"
    # The control: the same test passing at this revision publishes.
    await _run_and_record(harness, ctx, agent, {"answer": "Yes, it is"})
    assert (await _publish(harness, ctx, agent)).version == 1


async def test_a_robot_change_keeps_the_passing_tests_of_the_revision(
    harness: RealAgentsHarness,
) -> None:
    """The robot is metadata. Tests that passed at a revision still admit the
    publish after a robot-only change, which moves no revision; a content change still makes them
    run again."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    await harness.tests.create_test(ctx, agent, _says("yes"))
    await _run_and_record(harness, ctx, agent, {"answer": "Yes, it is"})
    passed_at = await _revision(harness, ctx, agent)
    rerolled = await harness.service.update_agent_draft(
        ctx, agent, passed_at, AgentDraftChange(avatar_seed="rbt_" + "3" * 16)
    )
    assert rerolled.revision == passed_at
    assert (await _publish(harness, ctx, agent)).version == 1
    # The control: a content change moves the revision, and the tests must pass at it again.
    moved = await harness.service.update_agent_draft(
        ctx, agent, await _revision(harness, ctx, agent), AgentDraftChange(prompt="answer yes!")
    )
    assert moved.revision > passed_at
    assert await _code(_publish(harness, ctx, agent)) == "agent.tests_failed"


async def test_publishing_with_failing_test_refused(harness: RealAgentsHarness) -> None:
    """The refusal names every test with no passing outcome at this revision: one that failed,
    and one never run here -- a test edit moves the revision, so an outcome of the draft before
    it does not count."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    failing = await harness.tests.create_test(ctx, agent, _says("yes"))
    await _run_and_record(harness, ctx, agent, {"answer": "no"})
    try:
        await _publish(harness, ctx, agent)
    except ApiError as exc:
        assert exc.code == "agent.tests_failed" and exc.details == {"failing_tests": [failing.id]}
    else:  # pragma: no cover - the assertion above is the test
        raise AssertionError("published with a failing test")
    await _run_and_record(harness, ctx, agent, {"answer": "yes"})
    unrun = await harness.tests.create_test(ctx, agent, _says("yes"))  # moves the revision
    try:
        await _publish(harness, ctx, agent)
    except ApiError as exc:
        assert set(exc.details["failing_tests"]) == {failing.id, unrun.id}
    else:  # pragma: no cover
        raise AssertionError("published with tests not run at this revision")
    assert harness.version_count(to_uuid(agent, "agt")) == 0


async def test_publish_override_of_failing_test_is_audited(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    await harness.tests.create_test(ctx, agent, _says("yes"))
    await _run_and_record(harness, ctx, agent, {"answer": "no"})
    published = await _publish(harness, ctx, agent, reason="known gap, tracked")
    assert published.version == 1
    payload = harness.su.execute(
        "SELECT payload FROM m06_agents.outbox WHERE type = 'agents.version.published'"
    ).fetchone()
    assert payload is not None and payload[0]["tests_overridden"] is True


async def test_override_is_in_the_audit_log(harness: RealAgentsHarness) -> None:
    """The override's entry: its action, the reason, and the failing test ids; and no override
    entry when nothing failed."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    test = await harness.tests.create_test(ctx, agent, _says("yes"))
    await _run_and_record(harness, ctx, agent, {"answer": "no"})
    await _publish(harness, ctx, agent, reason="known gap, tracked")
    row = harness.su.execute(
        "SELECT action, after FROM m13_observability.audit_entries "
        "WHERE target_id = %s AND action = 'agents.tests.overridden'",
        (agent,),
    ).fetchone()
    assert row is not None
    assert row[1]["reason"] == "known gap, tracked" and row[1]["failing_tests"] == [test.id]
    clean = await _draft(harness, ctx, "B")
    await harness.tests.create_test(ctx, clean, _says("yes"))
    await _run_and_record(harness, ctx, clean, {"answer": "yes"})
    await _publish(harness, ctx, clean, reason="nothing to override")
    none = harness.su.execute(
        "SELECT count(*) FROM m13_observability.audit_entries "
        "WHERE target_id = %s AND action = 'agents.tests.overridden'",
        (clean,),
    ).fetchone()
    assert none is not None and none[0] == 0


# ------------------------------------------------------------------ tests from runs


async def test_test_from_summary_only_run_is_refused(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)

    async def finished(summary_only: bool) -> str:
        run = await harness.m9.start_run(
            ctx,
            StartRunRequest(
                definition=DefinitionRef(kind="agent", id=agent, version=1),
                input={"message": "hello"},
                idempotency_key=f"k{summary_only}",
            ),
        )
        harness.m9.end(run.id, output={"answer": "planted"}, summary_only=summary_only)
        return run.id

    summary, kept = await finished(True), await finished(False)
    request = CreateAgentTestFromRunRequest
    refused = harness.tests.create_test_from_run(ctx, agent, request(run_id=summary))
    assert await _code(refused) == "agent.run_data_not_kept"
    made = await harness.tests.create_test_from_run(ctx, agent, request(run_id=kept))
    assert made.input == {"message": "hello"}
    assert made.assertions == [ExactFields(fields={"answer": "planted"})]
    other = await _draft(harness, ctx, "Other")
    assert (
        await _code(harness.tests.create_test_from_run(ctx, other, request(run_id=kept)))
        == "request.validation"
    )  # a run of another agent


# ------------------------------------------------------------------ the event job


async def test_event_job_writes_only_listed_tables(harness: RealAgentsHarness) -> None:
    """The event worker's login may write exactly ``agent_test_results`` (the outcome's three
    columns), ``knowledge_sets`` (failing a set its ingestion run left unfinished, oaf-api#49) and
    ``outbox`` in M6's schema -- C5's three -- and the job's real run touches only those."""
    rows = harness.su.execute(
        "SELECT table_name, privilege_type FROM information_schema.table_privileges "
        "WHERE grantee = 'oaf_worker' AND table_schema = 'm06_agents' "
        "AND privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE') "
        "UNION SELECT table_name, privilege_type FROM information_schema.column_privileges "
        "WHERE grantee = 'oaf_worker' AND table_schema = 'm06_agents' "
        "AND privilege_type IN ('INSERT', 'UPDATE')"
    ).fetchall()
    assert {r[0] for r in rows} == {"agent_test_results", "knowledge_sets", "outbox"}
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    await harness.tests.create_test(ctx, agent, _says("yes"))
    started = await harness.tests.run_tests(ctx, agent, RunAgentTestsRequest())
    assert await harness.end_test_run("t1", started.runs[0].run_id, output={"answer": "yes"}) == 1
    events = harness.su.execute(
        "SELECT payload FROM m06_agents.outbox WHERE type = 'agents.test_run.completed'"
    ).fetchall()
    assert [e[0] for e in events] == [{"agent_id": agent, "passed": 1, "failed": 0}]


async def test_an_outcome_is_recorded_once_against_the_case_as_it_ran(
    harness: RealAgentsHarness,
) -> None:
    """The job evaluates the case the pending row carries, not a later edit of the test, and a
    retried job records nothing twice."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    test = await harness.tests.create_test(ctx, agent, _says("yes"))
    started = await harness.tests.run_tests(ctx, agent, RunAgentTestsRequest())
    await harness.tests.update_test(
        ctx, agent, test.id, UpdateAgentTestRequest(assertions=[Contains(path="answer", text="no")])
    )
    run_id = started.runs[0].run_id
    assert await harness.end_test_run("t1", run_id, output={"answer": "yes"}) == 1
    assert await harness.end_test_run("t1", run_id, output={"answer": "no"}) == 0
    [result] = (await harness.tests.list_results(ctx, agent, PageParams())).items
    assert (result.status, result.test_id, result.run_id) == ("passed", test.id, run_id)


async def test_a_run_that_did_not_succeed_fails_its_tests(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    await harness.tests.create_test(ctx, agent, _says("yes"))
    started = await harness.tests.run_tests(ctx, agent, RunAgentTestsRequest())
    await harness.end_test_run("t1", started.runs[0].run_id, status="timed_out")
    [result] = (await harness.tests.list_results(ctx, agent, PageParams())).items
    assert result.status == "failed"


# ------------------------------------------------------------------ writing tests


async def test_a_test_is_a_draft_write_under_the_callers_lock(harness: RealAgentsHarness) -> None:
    owner = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, owner)
    before = await _revision(harness, owner, agent)
    test = await harness.tests.create_test(owner, agent, _says("yes"))
    assert test.id.startswith("atst_") and await _revision(harness, owner, agent) == before + 1
    await harness.service.release_lock(owner, agent)
    assert await _code(harness.tests.create_test(owner, agent, _says("x"))) == (
        "agent.lock_not_held"
    )
    await harness.service.acquire_lock(owner, agent)
    await harness.tests.delete_test(owner, agent, test.id)
    assert await _code(harness.tests.delete_test(owner, agent, test.id)) == "agent_test.not_found"


async def test_a_reviewer_is_pinned_at_its_published_version(harness: RealAgentsHarness) -> None:
    """P3S-11: the version a request names is replaced by the reviewer's current published one;
    an unpublished reviewer is an invalid assertion; with no reviewer run, the assertion fails."""
    ctx = await harness.context("t1", "session", "builder")
    reviewer = await _draft(harness, ctx, "Reviewer")
    agent = await _draft(harness, ctx)

    def judged() -> CreateAgentTestRequest:
        return CreateAgentTestRequest(
            input={"message": "hi"},
            assertions=[
                ReviewerJudges(
                    reviewer=DefinitionVersionRef(kind="agent", id=reviewer, version=7),
                    criteria="polite",
                )
            ],
        )

    assert await _code(harness.tests.create_test(ctx, agent, judged())) == (
        "agent_test.invalid_assertion"
    )
    await _publish(harness, ctx, reviewer)
    test = await harness.tests.create_test(ctx, agent, judged())
    [assertion] = test.assertions
    assert isinstance(assertion, ReviewerJudges) and assertion.reviewer.version == 1
    await _run_and_record(harness, ctx, agent, {"answer": "yes"})
    [result] = (await harness.tests.list_results(ctx, agent, PageParams())).items
    assert result.status == "failed"
    assert result.details[0].reason_key == "testformat.reviewer_unavailable"


async def test_unknown_assertions_and_other_agents_tests_are_refused(
    harness: RealAgentsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    other = await _draft(harness, ctx, "Other")
    empty = CreateAgentTestRequest(input={}, assertions=[Contains(path="answer", text="")])
    assert await _code(harness.tests.create_test(ctx, agent, empty)) == (
        "agent_test.invalid_assertion"
    )
    theirs = await harness.tests.create_test(ctx, other, _says("yes"))
    request = UpdateAgentTestRequest(name="renamed")
    assert await _code(harness.tests.update_test(ctx, agent, theirs.id, request)) == (
        "agent_test.not_found"
    )
    assert (
        await _code(harness.tests.run_tests(ctx, agent, RunAgentTestsRequest(test_ids=[theirs.id])))
        == "agent_test.not_found"
    )
    assert (await harness.tests.update_test(ctx, other, theirs.id, request)).name == "renamed"


async def test_an_agent_the_caller_cannot_see_answers_not_found_from_both_lists(
    harness: RealAgentsHarness,
) -> None:
    """The test list and the result list take the same gate as every other test route: an agent
    the caller cannot read is ``agent.not_found``, exactly as one that does not exist."""
    owner = await harness.context("t1", "session", "builder")
    stranger = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, owner)
    await harness.tests.create_test(owner, agent, _says("yes"))
    missing = "agt_" + "0" * 32
    for listing in (harness.tests.list_tests, harness.tests.list_results):
        assert await _code(listing(stranger, agent, PageParams())) == "agent.not_found"
        assert await _code(listing(stranger, missing, PageParams())) == "agent.not_found"
        assert (await listing(owner, agent, PageParams())) is not None  # the control


async def test_a_test_run_starts_on_a_snapshot_through_m9(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    run_id = await harness.tests.start_test_run(
        ctx, agent, StartAgentTestRunRequest(input={"message": "hi"})
    )
    kind, request = harness.m9.started[-1]
    assert (kind, request.test, request.definition.id) == ("session", True, agent)
    assert request.definition.test_snapshot_id is not None
    assert (
        harness.m9.runs[run_id].definition.test_snapshot_id == request.definition.test_snapshot_id
    )
    other = await harness.context("t2", "session", "builder")
    assert (
        await _code(harness.tests.start_test_run(other, agent, StartAgentTestRunRequest(input={})))
        == "agent.not_found"
    )


async def test_another_tenants_agent_is_not_found_before_m9_is_asked(
    harness: RealAgentsHarness,
) -> None:
    """An admin of another workspace holds every test action by role, so M1 alone would admit
    it for any agent id; the gate reads the agent under the wall first, so another tenant's agent
    is ``agent.not_found`` and M9 is never called with it."""
    owner = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, owner)
    stranger = await harness.context("t2", "session", "admin")
    calls = len(harness.m9.started)
    for refused in (
        harness.tests.start_test_run(stranger, agent, StartAgentTestRunRequest(input={})),
        harness.tests.create_test_from_run(
            stranger, agent, CreateAgentTestFromRunRequest(run_id="run_" + "0" * 32)
        ),
        harness.tests.run_tests(stranger, agent, RunAgentTestsRequest()),
        harness.tests.create_test(stranger, agent, _says("yes")),
    ):
        assert await _code(refused) == "agent.not_found"
    assert len(harness.m9.started) == calls
    # The control: the owner starts one.
    await harness.tests.start_test_run(owner, agent, StartAgentTestRunRequest(input={}))
    assert len(harness.m9.started) == calls + 1
