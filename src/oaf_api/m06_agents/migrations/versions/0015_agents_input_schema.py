# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The input an agent declares (OpenAgenticFramework#593; contract M06 *Amendments (2026-11-27,
OpenAgenticFramework#593)* point 1).

* ``agents.input_schema`` -- a JSON Schema whose top level is an object, or ``NULL`` for an agent
  that needs no input and may be run with none. Frozen as ``FrozenAgent.input_schema``. The kernel's
  ``input_schema_problem`` is the full check, at the write and again at publish; the column only
  keeps a non-object out. Existing agents declare none.
"""

from alembic import op

revision = "0015_agents_input_schema"
down_revision = "0014_knowledge_hnsw"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.agents ADD COLUMN input_schema jsonb "
    "CHECK (input_schema IS NULL OR jsonb_typeof(input_schema) = 'object')",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
