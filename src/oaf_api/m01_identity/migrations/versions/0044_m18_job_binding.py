# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_job_binding()`` for M18's table-owner role and the worker
(oaf-api#65).

M18's files wall (its revision ``0009_phase4``) now admits a ``job`` only as a plain job or as an
email firing's job on its own trigger's rows, and reads which from this function. Postgres checks
``EXECUTE`` on every function in a policy when a statement starts, whichever arm decides, so every
login that reads ``files`` behind the wall needs it: the API already has it (``0026``), the worker
reads ``files`` for the sweep, and M18's table owner runs A102 behind the wall. The function
answers only the credential in scope, so under any other kind it returns no row. The grant is this
chain's, as ``0029`` made the same two grantees' on ``oaf.current_file_link()``: the pin names
``0026``, which created the function.

After ``0043_assistant_event_jobs`` (oaf-api#484), main's head when this was written.
"""

from alembic import op

from oaf_api.db.guard.manifest import M18_OWNER

revision = "0044_m18_job_binding"
down_revision = "0043_assistant_event_jobs"
branch_labels = None
depends_on = None

GRANTS = (f"GRANT EXECUTE ON FUNCTION oaf.current_job_binding() TO {M18_OWNER}, oaf_worker",)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
