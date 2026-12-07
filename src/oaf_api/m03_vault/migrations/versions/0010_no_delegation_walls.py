# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3's tenant tables refuse a delegation (oaf-api#126; coordinator ruling, 2026-11-04).

A delegation's derived tenant is its buyer, so under the plain tenant wall a publisher's
delegation -- one minted from a support grant, and one minted for an installation with no grant at
all -- read the buyer's sealed secrets and its wrapped tenant keys. M02 OQ 4's measurement says a
secret is never readable under a support grant, and M02 *PublisherAccess* gives no delegation any
vault reach (``test_installation_access_never_reaches_secrets``). So every tenant table here --
``secrets``, ``tenant_keys``, ``tenant_key_state``, ``secret_access_log`` and ``outbox`` -- has its
one policy replaced by the tenant wall **and** a presented credential that is not a
``delegation``, in both directions: a delegation reads none of them and writes none of them.

The other kinds are untouched: the buyer's own sessions and keys, runs and jobs see exactly what
they saw. The installation tables carry no tenant and no application-role grant, and are not
changed.

Each policy is dropped and created again under the same name, so each table still has exactly one;
the guard's pin for each names this revision as the one that replaced the plain wall.
"""

from alembic import op

revision = "0010_no_delegation_walls"
down_revision = "0009_key_entry_stream"
branch_labels = None
depends_on = None

NO_DELEGATION_WALL = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation'"
)
TABLES = ("tenant_keys", "tenant_key_state", "secrets", "secret_access_log", "outbox")


def upgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP POLICY tenant_wall ON m03_vault.{table}")
        op.execute(
            f"CREATE POLICY tenant_wall ON m03_vault.{table} "
            f"USING ({NO_DELEGATION_WALL}) WITH CHECK ({NO_DELEGATION_WALL})"
        )


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
