# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Discarding a conversation (OpenAgenticFramework#664; contract M15 *Amendments (2026-11-29)*).

``conversations.closed_reason`` gains ``discarded``: its user closed the conversation and kept its
draft. No row changes. The columns it moves are already the API login's to move (0001).
"""

from alembic import op

revision = "0010_discarded_conversations"
down_revision = "0009_change_without_asking"
branch_labels = None
depends_on = None

SCHEMA = "m15_assistant"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.conversations DROP CONSTRAINT conversations_closed_reason_check",
    f"ALTER TABLE {SCHEMA}.conversations ADD CONSTRAINT conversations_closed_reason_check "
    "CHECK (closed_reason IN ('run_ended', 'start_failed', 'discarded'))",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
