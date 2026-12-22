# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A published version's trio: what it takes, does and gives (``m08_workflows.trio``).

``trio`` on ``workflow_versions``: the ``Trio`` publish computes from the frozen graph and writes
in the version's own insert, so it belongs to that row's ``content_hash``. ``listWorkflows`` reads
it for the live version.

**Nullable, and never backfilled.** A version published before this revision keeps ``NULL``, and its
trio is computed from its frozen graph when read. So the immutability trigger is not touched: no
frozen row is ever updated for this column. ``oaf_app``'s table-level SELECT and INSERT already
cover the column. Only its shape is checked here (an object); the slugs are the application's,
so a rename of a slug needs no migration.
"""

from alembic import op

revision = "0012_version_trio"
down_revision = "0011_migration_candidates"
branch_labels = None
depends_on = None

SCHEMA = "m08_workflows"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.workflow_versions ADD COLUMN trio jsonb "
    "CHECK (trio IS NULL OR jsonb_typeof(trio) = 'object')",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
