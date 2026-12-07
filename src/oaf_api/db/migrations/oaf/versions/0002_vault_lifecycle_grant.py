# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_tenant()`` for M3's lifecycle owner (contract M03, *Another
tenant's key*): M3's ``destroy_tenant_keys_for`` definer refuses a target equal to the caller's
derived tenant. A grant on an ``oaf`` function is made here, in the ``oaf`` chain, so the guard
that runs after this module's upgrade already sees the grant its pin lists.
"""

from alembic import op

revision = "0002_vault_lifecycle_grant"
down_revision = "0001_roles_and_authority"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("GRANT EXECUTE ON FUNCTION oaf.current_tenant() TO oaf_vault_lifecycle")


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
