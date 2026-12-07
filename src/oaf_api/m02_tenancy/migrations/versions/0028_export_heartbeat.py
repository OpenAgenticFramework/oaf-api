# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An export's heartbeat, so the abandon sweep tells a dead build from a slow one (oaf-api#31).

``0026``'s sweep failed any export still ``queued`` or ``running`` an hour after it was created. A
live build of a long run history is still paging M9 or writing its file at that point; the sweep
failed it under its feet, its finish then matched no ``running`` row, and the stored archive was
left owned by a failed export.

``heartbeat_at`` is touched by the build while it pages and before it stores, and the sweep reads
it instead of ``created_at``: only a build that has stopped beating for the window is abandoned.
It starts at the insert's own time, so a queued export that never began ages from when it was
asked for. The API login may move this one column, under the same wall as the rest.
"""

from alembic import op

revision = "0028_export_heartbeat"
down_revision = "0027_link_tenant_state"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"

TABLE_CHANGES = (
    f"ALTER TABLE {SCHEMA}.exports ADD COLUMN heartbeat_at timestamptz NOT NULL DEFAULT now()",
)

# At module level, so the guard's attribution test can read them; see oaf/0008.
GRANTS = (f"GRANT UPDATE (heartbeat_at) ON {SCHEMA}.exports TO oaf_app",)


def upgrade() -> None:
    for statement in (*TABLE_CHANGES, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
