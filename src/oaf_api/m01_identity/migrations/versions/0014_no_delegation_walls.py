# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's tenant tables refuse a delegation (oaf-api#126; coordinator ruling, 2026-11-04).

A delegation's derived tenant is its buyer, so under the plain tenant wall a publisher's
delegation read every one of the buyer's rows here: its invitations, teams and their members,
resources and shares, API keys, run scopes and sign-in policy. M02 *PublisherAccess* names none of
them as a delegation's reach, and a delegation is read-only in phase 1 (M02 OQ 4), so each of
these tables' one policy becomes the tenant wall **and** a presented credential that is not a
``delegation``, in both directions. ``outbox`` keeps the plain wall: no application role reads
it, and an event is written in the transaction of a change.

Nothing in M1's authorisation reads these tables under a delegation: ``authorize`` decides a
delegation's action from M2's ``delegation_actions`` before any role, share or run-scope read.
``register_resource`` admits a delegation's creations; a delegation creates nothing in phase 1,
and phase 5's installation writes bring the per-action check (M02 OQ 4) that will say which
writes it may make.

Each policy is dropped and created again under the same name, so the table still has exactly one;
the guard's pin for each names this revision as the one that replaced the plain wall.

Worker ruling: numbered 0014, not 0013. Open PR oaf-api#199 brings ``0013_keys_and_operator`` on
the same parent; whichever lands second moves its ``down_revision`` to the other.
"""

from alembic import op

revision = "0014_no_delegation_walls"
down_revision = "0012_refresh_families"
branch_labels = None
depends_on = None

SCHEMA = "m01_identity"
NO_DELEGATION_WALL = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation'"
)
TABLES = (
    "invitations",
    "teams",
    "team_members",
    "resources",
    "shares",
    "api_keys",
    "run_scopes",
    "tenant_auth_policy",
)


def upgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP POLICY tenant_wall ON {SCHEMA}.{table}")
        op.execute(
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} "
            f"USING ({NO_DELEGATION_WALL}) WITH CHECK ({NO_DELEGATION_WALL})"
        )


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
