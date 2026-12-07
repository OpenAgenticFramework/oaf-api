# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M4's tenant tables refuse a delegation (oaf-api#126; coordinator ruling, 2026-11-04).

A delegation's derived tenant is its buyer, so under the plain tenant wall a publisher's
delegation read every M4 row of the buyer. M04 section 2b admits a ``delegation`` to
``get_provider``, ``list_provider_models``, ``get_model_defaults``, ``get_model``, ``list_models``,
``get_defaults``, ``query_usage`` and ``get_run_spend`` (a publisher installing into its buyer,
phase 5), so ``providers``, ``models``, ``model_defaults`` and ``usage_records`` keep the plain
wall. The spend limits are read and set only by the buyer's own session or key
(``get_spend_limits``, ``set_spend_limits``) and checked only under a ``run``
(``record_usage``), so ``spend_limits`` and ``spend_limit_notices`` have their one policy replaced
by the tenant wall **and** a presented credential that is not a ``delegation``, in both
directions. ``outbox`` keeps the plain wall: no application role reads it.

Each policy is dropped and created again under the same name, so each table still has exactly one;
the guard's pin for each names this revision as the one that replaced the plain wall.
"""

from alembic import op

revision = "0002_no_delegation_walls"
down_revision = "0001_providers"
branch_labels = None
depends_on = None

SCHEMA = "m04_providers"
NO_DELEGATION_WALL = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation'"
)
TABLES = ("spend_limits", "spend_limit_notices")


def upgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP POLICY tenant_wall ON {SCHEMA}.{table}")
        op.execute(
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} "
            f"USING ({NO_DELEGATION_WALL}) WITH CHECK ({NO_DELEGATION_WALL})"
        )


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
