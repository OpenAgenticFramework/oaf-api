# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A92 and the authority schema for M8's event-job owner (oaf-api#70).

M8's events arrive with phase 4 Task 12, shipped ahead of its phase as M15's were. A job for one of
them is queued only through M8's own ``enqueue_event_job`` (A77, rulings R33 and R38), whose body
takes the tenant from M8's event row and hands it to ``oaf.enqueue_event_job_row`` (A92). A92 is
this chain's, so the ``EXECUTE`` on it and the ``USAGE`` on schema ``oaf`` it needs are granted
here, in one revision, as ``0043_assistant_event_jobs`` does for M15's owner.

The role name is imported rather than written, because ``oaf-lint`` refuses another module's name
in this chain's prose.
"""

from alembic import op

from oaf_api.db.guard.manifest import M08_EVENT_JOBS

revision = "0047_workflow_event_jobs"
down_revision = "0046_approval_link_owner"
branch_labels = None
depends_on = None

GRANTS = (
    f"GRANT USAGE ON SCHEMA oaf TO {M08_EVENT_JOBS}",
    f"GRANT EXECUTE ON FUNCTION oaf.enqueue_event_job_row(uuid, text, uuid) TO {M08_EVENT_JOBS}",
)

# A92 belongs to ``oaf_minting``, so its EXECUTE is granted as that role, taken back at once.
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
