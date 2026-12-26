# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""When a live version's triggers are still to be moved to it (oaf-api#16).

``workflows.trigger_move_pending_since`` is written in the transaction that makes a version live and
cleared once M11 has answered for that version (``oaf_api.trigger_repair``). NULL on every existing
row: which of them M11 already followed is not known here, and sending all of them again would turn
on triggers a person has turned off.
"""

from alembic import op

revision = "0013_trigger_move_pending"
down_revision = "0012_version_trio"
branch_labels = None
depends_on = None

SCHEMA = "m08_workflows"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.workflows ADD COLUMN trigger_move_pending_since timestamptz",
    f"CREATE INDEX workflows_trigger_move_pending_idx ON {SCHEMA}.workflows "
    "(tenant_id, trigger_move_pending_since) WHERE trigger_move_pending_since IS NOT NULL",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
