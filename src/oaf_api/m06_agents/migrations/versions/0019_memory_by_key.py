# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Memory kept under a key, by a workflow or an agent (oaf-api#112).

A note was an agent's. It can now be a workflow's instead, and it can have a ``key``: one text for
each key of one owner. A note with no key is what it was.

``workflow_id`` is M8's, so it is not a foreign key: ``deleteWorkflow`` deletes these rows in its
own transaction. Saving a key again deletes its row and inserts another, so a note is still never
rewritten and ``oaf_app`` still holds no ``UPDATE``.
"""

from alembic import op

revision = "0019_memory_by_key"
down_revision = "0018_migration_candidates"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.notes ALTER COLUMN agent_id DROP NOT NULL",
    f"ALTER TABLE {SCHEMA}.notes ADD COLUMN workflow_id uuid",
    f"ALTER TABLE {SCHEMA}.notes ADD COLUMN key text CHECK (length(key) BETWEEN 1 AND 200)",
    # A remembered text may be empty: an empty page is worth remembering too.
    f"ALTER TABLE {SCHEMA}.notes DROP CONSTRAINT notes_text_check",
    f"ALTER TABLE {SCHEMA}.notes ADD CONSTRAINT notes_text_check "
    "CHECK (key IS NOT NULL OR length(text) >= 1)",
    f"ALTER TABLE {SCHEMA}.notes ADD CONSTRAINT notes_one_owner "
    "CHECK (num_nonnulls(agent_id, workflow_id) = 1)",
    f"ALTER TABLE {SCHEMA}.notes ADD CONSTRAINT notes_key_owner "
    "CHECK (CASE WHEN key IS NULL THEN workflow_id IS NULL ELSE thread_id IS NULL END)",
    f"CREATE UNIQUE INDEX notes_by_workflow_key ON {SCHEMA}.notes (tenant_id, workflow_id, key) "
    "WHERE workflow_id IS NOT NULL",
    f"CREATE UNIQUE INDEX notes_by_agent_key ON {SCHEMA}.notes (tenant_id, agent_id, key) "
    "WHERE agent_id IS NOT NULL AND key IS NOT NULL",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
