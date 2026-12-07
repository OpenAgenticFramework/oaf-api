# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_credential_kind()`` for the trigger service's firing login
(oaf-triggers#24).

``oaf_triggers_worker`` reads a firing and its trigger, and records the firing's outcome, under the
firing job's own credential. The walls of M11's tables ask the kind of the credential in scope
through this function, and the kernel's scoped transaction asks it before anything else, so without
it every read under the job's credential fails. The grant is in this chain because
``0026_link_and_bound_job`` is the revision that last replaced the function (owner, grants and
configuration kept), so the pin's later grants are owed here (the shape of ``0033``).

It widens nothing else: the function answers only the caller's own scope.
"""

from alembic import op

from oaf_api.db.guard.manifest import TRIGGERS_WORKER

revision = "0038_triggers_worker_kind"
down_revision = "0037_triggers_definer_binding"
branch_labels = None
depends_on = None

GRANTS = (f"GRANT EXECUTE ON FUNCTION oaf.current_credential_kind() TO {TRIGGERS_WORKER}",)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
