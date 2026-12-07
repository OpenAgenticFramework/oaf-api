# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A run id as the subject of an event job (oaf-api#51).

The module event worker records, beside each job it queues, the id of the thing the job's event
is about (``event_jobs.subject_id``, oaf-api#37). Until now that was a workflow, watcher,
connection or provider id, and the column's ``CHECK`` admitted those four prefixes alone. M6's
run-end consumer queues its job under the **run** a ``run.run.*`` event names (M9's reader returns
it from oaf-orchestrator#88), so ``run_`` joins them. Still an id, never a payload; the alerts'
own ``subject_id`` is untouched (no alert is about a run).
"""

from alembic import op

revision = "0011_event_job_run_subjects"
down_revision = "0010_default_alert_rules"
branch_labels = None
depends_on = None

SCHEMA = "m13_observability"
SUBJECT_ID = r"^(wf|trg|conn|prv|run)_[0-9a-f]{32}$"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.event_jobs DROP CONSTRAINT event_jobs_subject_id_check",
    f"ALTER TABLE {SCHEMA}.event_jobs ADD CONSTRAINT event_jobs_subject_id_check "
    f"CHECK (subject_id ~ '{SUBJECT_ID}')",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
