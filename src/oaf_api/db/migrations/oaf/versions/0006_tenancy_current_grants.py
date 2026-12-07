# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_tenant()`` and ``oaf.current_credential_kind()`` for the tenancy
owner (ruling R21, binding note on oaf-api#13 of 2026-10-31).

Every cross-tenant definer M2 owns runs the R21 steps, and the first two of those steps *are* these
two calls: step 0 checks the caller's credential kind against the kinds the operation admits, and
step 1 compares the caller's derived tenant against the target's authority row. So the owner of
those definers has to be able to ask both questions, and until now it could ask neither.

As with ``0002_vault_lifecycle_grant`` and ``0005_purge_current_tenant_grant``, the grant on an
``oaf`` function is made here, in the ``oaf`` chain, so the guard that runs after this chain's
upgrade already sees the grant its pin lists. Granting it from M2's own definer migration instead
fails the ``oaf`` pass of the guard, which runs several modules earlier.

``oaf_tenancy`` cannot log in, and both functions answer only about the caller's own credential, so
the grant widens no role's reach: it lets a definer find out who is calling it, not reach further.
"""

from alembic import op

revision = "0006_tenancy_current_grants"
down_revision = "0005_purge_current_tenant_grant"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "GRANT EXECUTE ON FUNCTION oaf.current_tenant(), oaf.current_credential_kind() "
        "TO oaf_tenancy"
    )


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
