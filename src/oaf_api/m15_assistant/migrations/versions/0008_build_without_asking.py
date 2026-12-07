# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A build conversation's *Build and publish without asking* switch (OpenAgenticFramework#591;
contract M15 section 1 and section 3 *A first build, and building without asking*).

``conversations.build_without_asking_at`` is when the conversation's user turned the switch on;
``NULL`` is off. The check keeps it off outside ``build_agent`` / ``build_workflow`` whoever writes
the row, so a change, explain or onboarding conversation can never carry it.

The API login may move only this column of a conversation besides the ones 0001 and 0004 grant:
a conversation's user, mode and target still never change after its insert. Rows from before this
revision keep ``NULL``: the switch is off, as it was.
"""

from alembic import op

revision = "0008_build_without_asking"
down_revision = "0007_onboarding_suggestion"
branch_labels = None
depends_on = None

SCHEMA = "m15_assistant"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.conversations ADD COLUMN build_without_asking_at timestamptz",
    f"ALTER TABLE {SCHEMA}.conversations ADD CONSTRAINT conversations_build_switch_mode "
    "CHECK (build_without_asking_at IS NULL OR mode IN ('build_agent', 'build_workflow'))",
    f"GRANT UPDATE (build_without_asking_at) ON {SCHEMA}.conversations TO oaf_app",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
