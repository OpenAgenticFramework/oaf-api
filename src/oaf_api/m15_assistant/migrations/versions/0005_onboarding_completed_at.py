# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""When the onboarding wizard was last completed (oaf-orchestrator#147; contract M15
*Amendments (2026-11-26, oaf-orchestrator#147)* item 2).

``onboarding_profiles.completed_at`` is written by every save that completes the wizard -- one that
sets an answer or ``skipped`` -- and by no other: a ``question_asked`` count leaves it alone. An
``onboarding`` conversation has ended once its person's ``completed_at`` is at or after the
conversation's start, so its run's definition read and its messages answer
``assistant.conversation_closed`` and M9 ends the run at idle. ``updated_at`` could not say this:
every save moves it, so a repeat onboarding on a completed profile would have ended at its first
question.

No grant changes: ``oaf_app`` already holds ``UPDATE`` on the whole table (0001). Rows completed
before this revision keep ``NULL``, which ends no conversation; a conversation open across the
upgrade ends at its next completing save.
"""

from alembic import op

revision = "0005_onboarding_completed_at"
down_revision = "0004_tool_pins"
branch_labels = None
depends_on = None

SCHEMA = "m15_assistant"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.onboarding_profiles ADD COLUMN completed_at timestamptz",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
