# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A workflow test snapshot can be a migration's candidate (contract M08 *Amendments
(2026-12-10, OpenAgenticFramework#35)* point 1, ruling U6-12).

``migrateWorkflowGeneration`` runs the workflow's tests against the source version re-frozen on the
target generation. That candidate is an ordinary test snapshot with ``migration_source_version``
set to the version it was made from; its outcomes are read by the migration and never count for
publishing the draft, and its quick-agent engine pins are never reused by a publish of the draft.
``oaf_app`` already holds SELECT and INSERT on the table.
"""

from alembic import op

revision = "0011_migration_candidates"
down_revision = "0010_frozen_release_generation"
branch_labels = None
depends_on = None

SCHEMA = "m08_workflows"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.workflow_test_snapshots ADD COLUMN migration_source_version integer "
    "CHECK (migration_source_version IS NULL OR migration_source_version >= 1)",
    f"ALTER TABLE {SCHEMA}.workflow_test_snapshots ADD CONSTRAINT "
    "workflow_test_snapshots_candidate_has_generation CHECK (migration_source_version IS NULL "
    "OR release_generation IS NOT NULL)",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
