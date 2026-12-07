# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A conversation's run keeps the ``oaf/assistant`` copy it was first defined on (oaf-api#556;
contract M15 section 3, *The ``oaf/assistant`` package*, amended 2026-11-20; oaf-orchestrator#6).

``M15.get_assistant_definition`` answers ``tool_pins``: one pin per package tool, all at the newest
stored ``oaf/assistant`` copy **when the run is first defined**, and the same pins at every later
claim of that run, even after a newer copy is installed. ``tool_pins`` holds them, written once by
that first definition (``UPDATE ... WHERE tool_pins IS NULL``, so two first claims racing store one
answer and both read it back), and never rewritten.

The column's ``CHECK`` keeps it a non-empty JSON array. ``oaf_app`` gains ``UPDATE`` on this one
column; nothing else of a conversation is ever updated by it.

This revision also **merges the chain's two heads**: ``0003_change_undo`` and
``0003_conversation_model`` both follow ``0002_assistant_definers``.
"""

from alembic import op

revision = "0004_tool_pins"
down_revision = ("0003_change_undo", "0003_conversation_model")
branch_labels = None
depends_on = None

SCHEMA = "m15_assistant"

STATEMENTS: tuple[str, ...] = (
    f"""
    ALTER TABLE {SCHEMA}.conversations
        ADD COLUMN tool_pins jsonb
            CHECK (jsonb_typeof(tool_pins) = 'array' AND jsonb_array_length(tool_pins) > 0)
    """,
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (f"GRANT UPDATE (tool_pins) ON {SCHEMA}.conversations TO oaf_app",)


def upgrade() -> None:
    for statement in (*STATEMENTS, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
