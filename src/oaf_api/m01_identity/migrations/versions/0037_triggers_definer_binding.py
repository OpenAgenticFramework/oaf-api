# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_job_binding()`` for M11's definer owner (oaf-triggers#3).

M11's watcher item firing records one item's firing under the poll job's credential. It must refuse
unless that credential is a live ``job`` bound to a ``watcher_poll`` of **this** trigger (M01
*Amendments (2026-11-17, oaf-api#420)* items 3 and 4), or a poll credential of one watcher could
record firings for another watcher of the same tenant. It reads the binding through this function,
which answers only for the credential the transaction is scoped to (hash and tenant from the
scope's settings), so the grant reveals nothing about any other credential. It is granted to M11's
definer owner alone, as 0033 granted ``oaf.current_credential_kind()``.
"""

from alembic import op

from oaf_api.db.guard.manifest import M11_DEFINER

revision = "0037_triggers_definer_binding"
down_revision = "0036_firing_key_binding"
branch_labels = None
depends_on = None

GRANTS = (f"GRANT EXECUTE ON FUNCTION oaf.current_job_binding() TO {M11_DEFINER}",)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
