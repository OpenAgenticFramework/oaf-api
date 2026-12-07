# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_tenant()`` for the purge owner (ADR 0006 A6): M18's
``oaf.enqueue_tenant_purge()`` takes the tenant from the deleting credential's derived tenant and
never from an argument, so its owner has to be able to ask what that tenant is.

(M18's own schema is not named in this file: the data-access lint reads any module schema but
this one's as a foreign schema, in prose as much as in SQL.)

As with ``0002_vault_lifecycle_grant``, the grant on an ``oaf`` function is made here, in the
``oaf`` chain, so the guard that runs after this module's upgrade already sees the grant its pin
lists. Granting it from M18's own ``0001_tombstones`` instead fails the ``oaf`` pass of the
guard, which runs several modules earlier.

``oaf_purge`` cannot log in and this function answers only the caller's own scope, so the grant
widens no role's reach.
"""

from alembic import op

revision = "0005_purge_current_tenant_grant"
down_revision = "0004_internal_idempotency"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("GRANT EXECUTE ON FUNCTION oaf.current_tenant() TO oaf_purge")


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
