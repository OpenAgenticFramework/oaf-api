# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Drafts, the edit lock's lease, stop, copy and delete (oaf-api#47, phase 3 Task 3).

* ``edit_locks.version`` -- the compare-and-set token of the kernel's lock rule
  (``oaf_kernel.editlock``, P3S-9). A lock is written only when the stored version is still the one
  the decision was made against, so of two callers racing for a free or expired lock exactly one is
  told it holds it. Existing rows start at 1.
* ``edit_locks.released_at`` -- set when a lock is released. The row is kept and its version keeps
  growing: deleting it would restart the next acquire at version 1, and a compare-and-set holding
  a version read before the release would then succeed against somebody else's lock.
* ``agents.state`` gains ``deleted``, with ``deleted_at``. A published version is never deleted
  (``0006_agents_phase3``'s trigger), so ``deleteAgent`` keeps the agent row in a deleted state
  and every version number it ever published stays retired. A deleted agent is not found by any
  route; the versions something still pins keep answering ``get_frozen``.
* The application login's grants on the phase 3 tables this task writes: ``version_references``
  (``add_references``, ``release_references``, the delete check) and the outbox, insert only and
  only the columns an event is written with (R38: no application role reads an outbox; consumers
  use A76). ``agent_test_snapshots`` is granted with ``freeze_draft_for_test``, which is not built
  yet.
"""

from alembic import op

revision = "0008_agents_lifecycle"
down_revision = "0007_agents_definers"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.edit_locks "
    "ADD COLUMN version bigint NOT NULL DEFAULT 1 CHECK (version >= 1)",
    f"ALTER TABLE {SCHEMA}.edit_locks ADD COLUMN released_at timestamptz",
    f"ALTER TABLE {SCHEMA}.agents ADD COLUMN deleted_at timestamptz",
    f"ALTER TABLE {SCHEMA}.agents DROP CONSTRAINT agents_state_check",
    f"ALTER TABLE {SCHEMA}.agents ADD CONSTRAINT agents_state_check "
    "CHECK (state IN ('draft', 'published', 'deleted'))",
    f"ALTER TABLE {SCHEMA}.agents ADD CONSTRAINT agents_deleted_at_check "
    "CHECK ((state = 'deleted') = (deleted_at IS NOT NULL))",
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.version_references TO oaf_app",
    f"GRANT INSERT (tenant_id, type, actor_kind, actor_id, payload) ON {SCHEMA}.outbox TO oaf_app",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
