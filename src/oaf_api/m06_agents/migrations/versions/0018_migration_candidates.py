# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A test snapshot can be a migration's candidate (contract M06 *Amendments (2026-12-10,
OpenAgenticFramework#35)* point 1, ruling U6-12).

``migrateAgentGeneration`` runs the agent's tests against the source version re-frozen on the
target generation. That candidate is an ordinary test snapshot with ``migration_source_version``
set to the version it was made from; its outcomes are read by the migration and never count for
publishing the draft. ``oaf_app`` already holds SELECT and INSERT on the table.
"""

from alembic import op

revision = "0018_migration_candidates"
down_revision = "0017_frozen_release_generation"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.agent_test_snapshots ADD COLUMN migration_source_version integer "
    "CHECK (migration_source_version IS NULL OR migration_source_version >= 1)",
    f"ALTER TABLE {SCHEMA}.agent_test_snapshots ADD CONSTRAINT "
    "agent_test_snapshots_candidate_has_generation CHECK (migration_source_version IS NULL "
    "OR release_generation IS NOT NULL)",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
