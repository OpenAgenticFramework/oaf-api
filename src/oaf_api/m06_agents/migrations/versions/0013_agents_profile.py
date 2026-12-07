# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The rest of the agent profile (oaf-api#47, slice 3).

* ``agents.long_lived`` -- design 6.6's per-agent one-shot or long-lived choice, frozen as
  ``FrozenAgent.long_lived`` (oaf-kernel#175). Existing agents are one-shot.
* ``agents.idle_pause_s`` -- how long a long-lived run may sit idle before M9 pauses it
  (P3S-10). ``NULL`` is the default (600 s), which is also what an older version reads back as.

Every other profile field already has its column (``0001_agents``): this task fills them in.
"""

from alembic import op

revision = "0013_agents_profile"
down_revision = "0012_agent_tests"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.agents ADD COLUMN long_lived boolean NOT NULL DEFAULT false",
    f"ALTER TABLE {SCHEMA}.agents ADD COLUMN idle_pause_s integer "
    "CHECK (idle_pause_s IS NULL OR idle_pause_s >= 1)",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
