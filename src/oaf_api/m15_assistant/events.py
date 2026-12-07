# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M15's events (contract M15 section 4) and the ``run.run.*`` consumer's job.

**Emitted** to ``m15_assistant.outbox`` in the transaction of the change (R10), read by others
through A76 (``m15_assistant.read_outbox``): ``assistant.conversation.started``,
``assistant.change.recorded`` and ``assistant.onboarding.completed``, and
``assistant.change.undone`` with undo (oaf-api#53). Payloads are ids and flags, never text a
person typed.

**Consumed**: ``run.run.succeeded``, ``run.run.failed``, ``run.run.cancelled`` and
``run.run.timed_out`` of an assistant run close its conversation. The job runs under the ``job``
credential M1 mints for it and writes ``conversations`` alone (section 1, C5);
``close_for_run`` is that write, and ``RunEnded`` the job's handler: the event worker queues an
``m15`` job for the run-end events of an ``assistant`` run only (``dispatch.assistant_runs``).
Until oaf-api#599 nothing subscribed it, so a conversation whose run failed stayed ``open`` for
good and the UI waited on it. The pending-action events need no write here: M9 signals the run
itself (R14).
"""

import uuid
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

__all__ = [
    "CHANGE_RECORDED",
    "CHANGE_UNDONE",
    "CONVERSATION_STARTED",
    "EVENT_TYPES",
    "ONBOARDING_COMPLETED",
    "RUN_ENDED",
    "RunEnded",
    "change_recorded",
    "change_undone",
    "close_for_run",
    "conversation_started",
    "onboarding_completed",
]

CONVERSATION_STARTED = "assistant.conversation.started"
CHANGE_RECORDED = "assistant.change.recorded"
CHANGE_UNDONE = "assistant.change.undone"
ONBOARDING_COMPLETED = "assistant.onboarding.completed"
#: Section 4's emitted types, exactly; the outbox's check constraint holds the same list.
EVENT_TYPES = (CONVERSATION_STARTED, CHANGE_RECORDED, CHANGE_UNDONE, ONBOARDING_COMPLETED)

#: The M9 events that end a conversation: its assistant run reached a final state.
RUN_ENDED = frozenset(
    {"run.run.succeeded", "run.run.failed", "run.run.cancelled", "run.run.timed_out"}
)

_CLOSE = text(
    "UPDATE m15_assistant.conversations SET state = 'closed', closed_at = now(), "
    "closed_reason = 'run_ended' WHERE run_id = :run AND state = 'open' RETURNING id"
)


async def close_for_run(engine: AsyncEngine, ctx: TenantContext, run_id: str) -> bool:
    """Close the conversation of the run that ended, under the ``job`` credential, which reaches
    ``conversations`` alone (C5). True when one was open."""
    if ctx.credential != "job":
        raise ApiError("auth.credential_kind_not_accepted", status=403)
    async with scoped_transaction(engine, ctx) as conn:
        closed = (await conn.execute(_CLOSE, {"run": run_id})).first()
    return closed is not None


class JobSubjects(Protocol):
    """The subject the worker recorded with a job: here, the run the event is about."""

    async def job_subject(self, conn: AsyncConnection, job: uuid.UUID) -> str | None: ...


class RunEnded:
    """The ``m15`` job's handler: the run the job is queued on ended, so its conversation closes.

    ``engine`` is the event worker's login; everything runs under the job's credential. A run that
    has no conversation, or one already closed, is done and not retried."""

    def __init__(self, engine: AsyncEngine, subjects: JobSubjects) -> None:
        self._engine = engine
        self._subjects = subjects

    async def __call__(self, ctx: TenantContext, event_id: uuid.UUID) -> bool:
        del event_id  # the run is the job's subject, recorded when the job was queued
        if ctx.credential != "job":
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        async with scoped_transaction(self._engine, ctx) as conn:
            run_id = await self._subjects.job_subject(conn, to_uuid(ctx.actor.id, "job"))
        if run_id is None:
            return False
        return await close_for_run(self._engine, ctx, run_id)


def conversation_started(
    conversation_id: str, mode: str, target_id: str | None, run_id: str
) -> dict[str, Any]:
    payload: dict[str, Any] = {"conversation_id": conversation_id, "mode": mode, "run_id": run_id}
    if target_id is not None:
        payload["target_id"] = target_id
    return payload


def change_recorded(
    change_id: str, conversation_id: str, operation_id: str, target_kind: str, target_id: str
) -> dict[str, Any]:
    return {
        "change_id": change_id,
        "conversation_id": conversation_id,
        "operation_id": operation_id,
        "target_kind": target_kind,
        "target_id": target_id,
    }


def change_undone(change_id: str, target_id: str) -> dict[str, Any]:
    return {"change_id": change_id, "target_id": target_id}


def onboarding_completed(user_id: str, skipped: bool, questions_asked: int) -> dict[str, Any]:
    return {"user_id": user_id, "skipped": skipped, "questions_asked": questions_asked}
