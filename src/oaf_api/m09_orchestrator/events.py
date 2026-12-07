# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M9's run-event reader (A76) and event-job definer (A77) on the worker's connection
(oaf-orchestrator#51).

Both definers are oaf-orchestrator's (``0003i_run_events_reader``, the reader recreated at
``0003u_run_events_run_id``); this file only calls them, and lives in a directory named for M9 for
rule 1: only this module's code names this module's schema. ``read_run_events`` returns whole
finished transactions as ``(xact, event_id, event_type, subject_id, run_id, run_kind)``: the
subject is the failed run's workflow id for ``run.run.failed`` of a workflow's run (oaf-api#423
ruling 1) and NULL otherwise; the run id and kind name the run a lifecycle event is about
(oaf-orchestrator#87, #88). Never a payload. Both refuse every login but ``oaf_worker``.

**The run id and kind are what M6's and M8's run-end consumers are queued on** (``dispatch``'s
the run-id selectors for M6 and M8): a saved agent or workflow test result is recorded only
when its run's end event reaches them. While this reader dropped the two columns, the worker never
subscribed either consumer, so every saved test stayed ``pending`` for good although its run had
ended (OpenAgenticFramework#76: in the phase 3 assistant exit run, all four saved test runs
succeeded within five seconds with answers their assertions accept, and none was ever recorded).

The columns are read by name from ``SELECT *`` rather than listed, so a database still on
``0003i`` (four columns; the guard's ``results_earlier`` admits it before ``0003u``) reads as
events that name no run -- which the run-end consumers skip -- instead of failing the reader and
M13's alerts with it.
"""

import uuid

from oaf_kernel.ids import from_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

_READ_EVENTS = text("SELECT * FROM m09_orchestrator.read_run_events(:after, :n) ORDER BY xact")
# A77: one job for this consumer and event; the tenant comes from M9's event row, never from here.
_ENQUEUE_EVENT_JOB = text("SELECT m09_orchestrator.enqueue_event_job(:event, :consumer)")

#: One row of ``read``: ``(xact, event_id, event_type, subject_id, run_id, run_kind)``.
RunEventRow = tuple[int, uuid.UUID, str, str | None, str | None, str | None]


def _run_id(value: object) -> str | None:
    """M9's run id as every M9 caller spells it (``run_<hex>``), from the reader's ``uuid``."""
    if value is None:
        return None
    return from_uuid(value if isinstance(value, uuid.UUID) else uuid.UUID(str(value)), "run")


class OrchestratorEventSource:
    """M9's two event-worker definers on a connection the worker already holds."""

    #: The name the worker files this emitter's cursor under.
    name = "m09_orchestrator"
    #: Whether ``read`` returns a ``run.run.*`` event's run id and run kind as its fifth and sixth
    #: columns (``0003u``, oaf-orchestrator#88; pinned by the guard). M6's and M8's run-end
    #: consumers (oaf-api#51, oaf-api#60) are subscribed only when it does.
    run_ids = True

    async def read(self, conn: AsyncConnection, after: int, limit: int) -> list[RunEventRow]:
        rows = (await conn.execute(_READ_EVENTS, {"after": after, "n": limit})).all()
        out: list[RunEventRow] = []
        for r in rows:
            row = r._mapping
            kind = row.get("run_kind")
            out.append(
                (
                    int(row["xact"]),
                    row["event_id"],
                    str(row["event_type"]),
                    None if row["subject_id"] is None else str(row["subject_id"]),
                    _run_id(row.get("run_id")),
                    None if kind is None else str(kind),
                )
            )
        return out

    async def enqueue(self, conn: AsyncConnection, event_id: uuid.UUID, consumer: str) -> uuid.UUID:
        job = (
            await conn.execute(_ENQUEUE_EVENT_JOB, {"event": event_id, "consumer": consumer})
        ).scalar_one()
        return uuid.UUID(str(job))
