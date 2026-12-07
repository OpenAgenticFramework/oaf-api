# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M15's undo moves a change record's state (oaf-api#53, phase 3 Task 9).

``0001_assistant`` granted the application login ``SELECT, INSERT`` on ``changes`` and left the
state's move to undo. ``undoAssistantChange`` moves a change from ``applied`` to ``undone``, or to
``superseded`` when its target changed since; nothing else of a change is ever rewritten, so the
grant is that one column. The wall is unchanged (no ``job``, no delegation, no ``file_link``).
"""

from alembic import op

revision = "0003_change_undo"
down_revision = "0002_assistant_definers"
branch_labels = None
depends_on = None

SCHEMA = "m15_assistant"

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (f"GRANT UPDATE (state) ON {SCHEMA}.changes TO oaf_app",)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
