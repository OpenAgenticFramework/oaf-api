# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ``m15`` run-end consumer in the event worker (oaf-api#599).

On a release install an onboarding conversation whose run failed at its claim
(``run.run.failed {"reason": "platform.unavailable"}``) stayed ``open`` for good: nothing in the
worker subscribed M15 to M9's run-end events, so ``close_for_run`` never ran and the UI waited on
the conversation. These drive the job through a real A77 (M13's, standing in for M9's, which
queues the same `oaf.enqueue_event_job_row`) and a real job credential.
"""

from oaf_kernel.ids import to_uuid
from pydantic import SecretStr

from oaf_api.events.dispatch import M15, assistant_run_id, assistant_runs, workflow_run_id
from oaf_api.events.reader import OutboxReader
from oaf_api.events.worker import JobRunner, Worker, build_worker
from oaf_api.m13_observability.consumers import EventCursors
from oaf_api.m15_assistant.events import RunEnded
from tests.m06.test_agent_test_runs import _RunIdSource
from tests.m15.harness import RealAssistantHarness


def _m15_worker(harness: RealAssistantHarness, source: _RunIdSource) -> Worker:
    cursors = EventCursors()
    dispatch = assistant_runs(RunEnded(harness.worker, cursors))
    return Worker(
        OutboxReader(harness.worker, {source.name: source}, cursors),
        JobRunner(harness.worker, dispatch, cursors),
        dispatch,
    )


def _state(harness: RealAssistantHarness, conversation_id: str) -> tuple[str, str | None]:
    row = harness.su.execute(
        "SELECT state, closed_reason FROM m15_assistant.conversations WHERE id = %s",
        (to_uuid(conversation_id, "asc"),),
    ).fetchone()
    assert row is not None
    return (row[0], row[1])


def _jobs(harness: RealAssistantHarness) -> list[str]:
    rows = harness.su.execute(
        "SELECT state FROM oaf.jobs WHERE kind = 'event' AND consumer = 'm15' ORDER BY created_at"
    ).fetchall()
    return [r[0] for r in rows]


async def test_a_failed_assistant_run_closes_its_conversation_through_the_worker(
    harness: RealAssistantHarness,
) -> None:
    """``run.run.failed`` of an assistant run queues one ``m15`` job, which closes that run's
    conversation with ``run_ended`` under its job credential. Another kind's run end, and an event
    that names no run, queue nothing; the other open conversation stays open."""
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    failed = await a.start_conversation(ana, "onboarding", None)
    kept = await a.start_conversation(ana, "build_agent", None)
    source = _RunIdSource(harness, "t1")
    source.plant("run.run.failed", kept.run_id, "agent")  # same id, not an assistant's run
    source.plant("run.run.failed", None, None)
    source.plant("run.run.failed", failed.run_id, "assistant")
    worker = _m15_worker(harness, source)
    assert await worker.drain() == 1
    assert _state(harness, failed.id) == ("closed", "run_ended")
    assert (await a.get_conversation(ana, failed.id)).state == "closed"
    assert _state(harness, kept.id) == ("open", None)
    assert _jobs(harness) == ["done"]
    # A second end of the same run closes nothing more, and its job is done, not retried.
    source.plant("run.run.cancelled", failed.run_id, "assistant")
    assert await worker.drain() == 1
    assert _jobs(harness) == ["done", "done"]


async def test_each_final_state_of_an_assistant_run_closes_its_conversation(
    harness: RealAssistantHarness,
) -> None:
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    source = _RunIdSource(harness, "t1")
    ended: dict[str, str] = {}
    for event in ("run.run.succeeded", "run.run.failed", "run.run.cancelled", "run.run.timed_out"):
        conversation = await a.start_conversation(ana, "build_agent", None)
        ended[event] = conversation.id
        source.plant(event, conversation.run_id, "assistant")
    running = await a.start_conversation(ana, "build_agent", None)
    source.plant("run.run.starting", running.run_id, "assistant")  # not a final state
    assert await _m15_worker(harness, source).drain() == 4
    assert {e: _state(harness, c)[0] for e, c in ended.items()} == dict.fromkeys(ended, "closed")
    assert _state(harness, running.id) == ("open", None)


async def test_the_production_worker_subscribes_the_m15_consumer(
    harness: RealAssistantHarness,
) -> None:
    """``build_worker`` subscribes M15 to M9's run-end events whenever M9's source returns run
    ids, with no orchestrator client: the job reads nothing from M9 (oaf-api#599, where no
    consumer was subscribed and ``close_for_run`` never ran)."""
    token = SecretStr("worker-token-0123456789abcdef0123456789")
    worker, clients = build_worker(harness.worker, token, "http://api-internal.test:9000")
    try:
        [m15] = [d for d in worker.dispatches if d.consumer == M15 == "m15"]
        [subscription] = m15.subscriptions
        assert subscription.emitter == "m09_orchestrator"
        assert subscription.needs_subject and subscription.subject_of is assistant_run_id
        assert subscription.types == {
            "run.run.succeeded",
            "run.run.failed",
            "run.run.cancelled",
            "run.run.timed_out",
        }
        assert all(m15.handler(t) is not None for t in subscription.types)
    finally:
        for client in clients:
            await client.aclose()


def test_the_m15_consumer_queues_jobs_for_assistant_runs_only() -> None:
    row = (1, "evt", "run.run.failed", None, "run_abc", "assistant")
    assert assistant_run_id(row) == "run_abc" and workflow_run_id(row) is None
    assert assistant_run_id((1, "evt", "run.run.failed", None, "run_abc", "agent")) is None
    assert assistant_run_id((1, "evt", "run.run.failed", None, None, "assistant")) is None
    assert assistant_run_id((1, "evt", "run.run.failed", None)) is None
