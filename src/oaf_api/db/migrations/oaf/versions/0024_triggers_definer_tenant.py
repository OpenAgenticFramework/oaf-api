# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_tenant()`` for M11's definer owner (oaf-triggers#1).

M11's test-button definer, A14 ``oaf.enqueue_trigger_run(uuid, text)`` (oaf-triggers'
``0002_oaf_definers``), is executable by ``oaf_app`` "only for a trigger of the caller's derived
tenant" (contract M11 section 2): it takes that tenant from ``oaf.current_tenant()``, never from an
argument. The owner already enters this schema (M1's revision 0026 granted it A95 and A105 here).
The grant is this chain's to make, because the function is ``0001``'s.

It widens nothing else: the function answers only the caller's own scope.
"""

from alembic import op

from oaf_api.db.guard.manifest import M11_DEFINER

revision = "0024_triggers_definer_tenant"
down_revision = "0023_no_file_link_walls"
branch_labels = None
depends_on = None

GRANTS = (f"GRANT EXECUTE ON FUNCTION oaf.current_tenant() TO {M11_DEFINER}",)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
