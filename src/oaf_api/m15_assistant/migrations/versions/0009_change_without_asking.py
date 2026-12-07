# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""*Change and publish without asking* in a change conversation (OpenAgenticFramework#634; contract
M15 section 3 *Changing without asking*).

The same column as the per-build switch, ``conversations.build_without_asking_at``, is now also set
in ``change_agent`` / ``change_workflow``. The check that kept it off outside the two build modes is
replaced by one that keeps it off in ``explain`` and ``onboarding``, whoever writes the row. No row
changes: every change conversation from before this revision has it ``NULL``, so off.
"""

from alembic import op

revision = "0009_change_without_asking"
down_revision = "0008_build_without_asking"
branch_labels = None
depends_on = None

SCHEMA = "m15_assistant"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.conversations DROP CONSTRAINT conversations_build_switch_mode",
    f"ALTER TABLE {SCHEMA}.conversations ADD CONSTRAINT conversations_build_switch_mode "
    "CHECK (build_without_asking_at IS NULL OR mode IN "
    "('build_agent', 'build_workflow', 'change_agent', 'change_workflow'))",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
