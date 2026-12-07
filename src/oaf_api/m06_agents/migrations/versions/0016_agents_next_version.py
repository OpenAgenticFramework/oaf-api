# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Changing a published agent (OpenAgenticFramework#597; contract M06 *Changing a published
agent*).

* ``agents.first_published_at`` -- when the agent was first published, kept through a stop. A
  target that has ever been published asks a person before a risky change (M09 ``CHANGE_RISK``).
  Backfilled from the agent's oldest version.
* ``agents.last_live_version`` -- the live version, or for a stopped agent the one that was live
  when it stopped. A publish or a roll back moves it, a stop keeps it; the publish card's diff is
  against it. Backfilled from the live version, else the highest one.

The outbox admits the new ``agents.version.rolled_back`` event. Both columns are covered by the
table-level grants of ``0001_agents``; no definer reads them.
"""

from alembic import op

revision = "0016_agents_next_version"
down_revision = "0015_agents_input_schema"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"

#: Section 4's event types, with the roll back's (OpenAgenticFramework#597).
EVENT_TYPES = (
    "agents.agent.created",
    "agents.agent.deleted",
    "agents.version.published",
    "agents.agent.stopped",
    "agents.knowledge_set.ready",
    "agents.knowledge_set.failed",
    "agents.test_run.completed",
    "agents.version.rolled_back",
)

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.outbox DROP CONSTRAINT outbox_type_check",
    f"ALTER TABLE {SCHEMA}.outbox ADD CONSTRAINT outbox_type_check CHECK (type IN ("
    + ", ".join(f"'{t}'" for t in EVENT_TYPES)
    + "))",
    f"ALTER TABLE {SCHEMA}.agents ADD COLUMN first_published_at timestamptz",
    f"ALTER TABLE {SCHEMA}.agents ADD COLUMN last_live_version integer "
    "CHECK (last_live_version IS NULL OR last_live_version >= 1)",
    f"UPDATE {SCHEMA}.agents a SET "
    f"first_published_at = (SELECT min(v.created_at) FROM {SCHEMA}.agent_versions v "
    "WHERE v.agent_id = a.id), "
    "last_live_version = COALESCE(a.current_version, "
    f"(SELECT max(v.version) FROM {SCHEMA}.agent_versions v WHERE v.agent_id = a.id))",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
