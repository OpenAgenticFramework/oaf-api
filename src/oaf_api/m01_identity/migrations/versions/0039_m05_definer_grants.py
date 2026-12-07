# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A92 and A95 for M5's definer owners (oaf-api#39).

M5's phase 3 definers (its revision 0006) call two of this chain's functions:

* its ``enqueue_event_job`` (A77) hands the tenant it read from its own event row to
  ``oaf.enqueue_event_job_row`` (A92), as every emitting module's does;
* its ``consume_oauth_flow`` (A39) asks ``oaf.mint_bound_job_credential`` (A95) for the flow's bound
  ``job`` credential, which list A row 95 makes executable by A39's owner and A80's only.

Both functions are the minting role's, so ``EXECUTE`` on each is granted here, in the chain that
creates them, as that role: the momentary grant of ``0034_alert_event_jobs``, taken back at once.
The ``USAGE`` on schema ``oaf`` each owner needs is granted with M5's definers. The role names are
imported rather than written, because ``oaf-lint`` refuses another module's name in this chain's
prose.
"""

from alembic import op

from oaf_api.db.guard.manifest import M05_EVENT_JOBS, M05_OAUTH

revision = "0039_m05_definer_grants"
down_revision = "0038_triggers_worker_kind"
branch_labels = None
depends_on = None

GRANTS = (
    f"GRANT EXECUTE ON FUNCTION oaf.enqueue_event_job_row(uuid, text, uuid) TO {M05_EVENT_JOBS}",
    f"GRANT EXECUTE ON FUNCTION oaf.mint_bound_job_credential(text, uuid) TO {M05_OAUTH}",
)

STATEMENTS = (
    "GRANT oaf_minting TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "SET ROLE oaf_minting",
    *GRANTS,
    "RESET ROLE",
    "REVOKE oaf_minting FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
