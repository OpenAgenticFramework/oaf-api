# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A92 and the authority schema for M9's and M11's event-job owners (oaf-orchestrator#51,
oaf-triggers#16).

M13's alert consumers (oaf-api#423) need a job queued for each ``run.run.failed`` of M9 and each
``trigger.watcher.stopped`` of M11. A job is queued only through the emitting module's own
``enqueue_event_job`` (A77, rulings R33 and R38), whose body takes the tenant from that module's
event row and hands it to ``oaf.enqueue_event_job_row`` (A92). Those two A77s are written in their
own repositories; their owners are phase 2 roles that bootstrap already creates, and A92 is this
chain's, so the ``EXECUTE`` and the ``USAGE`` on schema ``oaf`` it needs are granted here. Without
the ``USAGE`` the ``EXECUTE`` is dead letter (oaf-api#186), so both are made in one revision.

It widens nothing else: A92 inserts one ``event`` job for a tenant its caller read from its own
row, and refuses a consumer outside its fixed list. The role names are imported rather than
written, because ``oaf-lint`` refuses another module's name in this chain's prose.
"""

from alembic import op

from oaf_api.db.guard.manifest import ALERT_EVENT_JOB_ROLES

revision = "0034_alert_event_jobs"
down_revision = "0033_triggers_definer_kind"
branch_labels = None
depends_on = None

_ROLES = ", ".join(sorted(ALERT_EVENT_JOB_ROLES))

GRANTS = (
    f"GRANT USAGE ON SCHEMA oaf TO {_ROLES}",
    f"GRANT EXECUTE ON FUNCTION oaf.enqueue_event_job_row(uuid, text, uuid) TO {_ROLES}",
)

# A92 belongs to ``oaf_minting``, so its EXECUTE is granted as that role: the momentary grant of
# ``0023_run_credential_for_a_claim``, taken back at once.
STATEMENTS = (
    GRANTS[0],
    "GRANT oaf_minting TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "SET ROLE oaf_minting",
    GRANTS[1],
    "RESET ROLE",
    "REVOKE oaf_minting FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
