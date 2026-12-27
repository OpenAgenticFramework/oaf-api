# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_tenant()`` for M9's definer owner (oaf-orchestrator#30).

``oaf.claim_is_current(uuid, bigint)`` (A20, oaf-orchestrator's ``0004i_claim_is_current_tenant``)
answers a caller with a tenant credential about that tenant's runs only, and takes the tenant from
this function, never from an argument. The grant is this chain's to make, because the function is
``0001``'s. It widens nothing else: the function answers only the caller's own scope.
"""

from alembic import op

from oaf_api.db.guard.manifest import M09_DEFINER

revision = "0035_orchestrator_definer_tenant"
down_revision = "0034_narrow_sweep_reads"
branch_labels = None
depends_on = None

GRANTS = (f"GRANT EXECUTE ON FUNCTION oaf.current_tenant() TO {M09_DEFINER}",)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
