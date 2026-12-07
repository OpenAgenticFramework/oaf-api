# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The module event worker's own state: a cursor per emitter, and each queued job's event type.

oaf-api#14 (phase 1 Task 19b). M13's consumers run in ``oaf-worker``, which reads each emitting
module's outbox through that module's reader definer and queues one event job per matching event
through that module's ``enqueue_event_job``. Both tables are installation tables with no tenant
column, written only by ``oaf_worker``:

* ``event_cursors`` -- one row per (consumer, emitter): the emitter's transaction cursor, the
  ``xact`` the last read returned (oaf-api#185). It advances in the same transaction that queues
  the jobs, so a crash between the two re-reads the events and A92's one-job-per-consumer-and-event
  rule makes the second enqueue return the first job.
* ``event_jobs`` -- the event type of each job the worker queued, written in that same transaction.
  The job row carries the consumer and the event id and not the type, and the worker cannot look
  an event up by id in another module's outbox: the reader definers read forward from a cursor and
  nothing else. Recording the type it already read is what lets the job be dispatched by
  ``(consumer, event type)`` without a new authority definer for a lookup.

Neither holds anything a tenant owns: transaction ids, event type names, the emitter's name and
job ids. ``oaf_worker`` holds ``SELECT, INSERT, UPDATE`` on the cursors and ``SELECT, INSERT`` on
the job types; nobody holds ``DELETE``, and ``oaf_app`` holds nothing, because the API process runs
no consumer.
"""

from alembic import op

revision = "0002_event_cursors"
down_revision = "0001_audit_and_email"
branch_labels = None
depends_on = None

SCHEMA = "m13_observability"

STATEMENTS: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.event_cursors (
        consumer text NOT NULL,
        emitter text NOT NULL,
        cursor bigint NOT NULL DEFAULT 0 CHECK (cursor >= 0),
        PRIMARY KEY (consumer, emitter)
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.event_jobs (
        job_id uuid PRIMARY KEY,
        emitter text NOT NULL,
        event_type text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    f"GRANT SELECT, INSERT, UPDATE ON {SCHEMA}.event_cursors TO oaf_worker",
    f"GRANT SELECT, INSERT ON {SCHEMA}.event_jobs TO oaf_worker",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
