# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The agent's robot is stored: its seed, and the key of the robot it draws (``robot_key.py``).

* ``agents.avatar_seed`` -- the text the UI hashes into the agent's robot. **Backfilled with the
  text it hashed until now**, the agent's boundary id (``agt_`` and the id's 32 hex digits, the
  kernel's ``from_uuid``), so no robot changes with the upgrade. Then ``NOT NULL``: every agent has
  one, and every write of the service sets one. The default (``rbt_`` and 16 random hex digits) is
  only for a row inserted some other way, so such an insert keeps working. Metadata, like the
  edit lock: not draft content, never frozen into a version, never exported.
* ``agents.robot_key`` -- the robot a 16 or 20 px tile draws (0 to 23,039), written with every
  seed from this release on. **Left null on the rows that exist now**: computing it takes the
  hash, which is Python's, so ``oaf-agent-robots --apply`` fills it, after its dry run has counted
  the duplicates that would change. Until then the API computes a null row's key from its seed.
* ``agents_live_robots`` -- the workspace's live keys, which every create reads under its robot
  lock. Not unique yet: the unique index comes with the next revision, once the duplicates are
  resolved on each installation.

**The backfill lifts the tenant wall for its one update.** ``agents`` forces row-level security on
its owner too, and the migrate login is not ``BYPASSRLS`` and carries no tenant, so a plain
``UPDATE`` would change no row and the ``NOT NULL`` after it would fail. ``NO FORCE`` for the
update and ``FORCE`` again in the same transaction, as M1's two-factor backfill does; the guard
checks the wall is forced after every pass.
"""

from alembic import op

revision = "0025_agent_robot_seed"
down_revision = "0024_version_content_hash"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.agents ADD COLUMN avatar_seed text "
    "CHECK (avatar_seed ~ '^[A-Za-z0-9_-]{1,64}$')",
    f"ALTER TABLE {SCHEMA}.agents NO FORCE ROW LEVEL SECURITY",
    f"UPDATE {SCHEMA}.agents SET avatar_seed = 'agt_' || replace(id::text, '-', '')",
    f"ALTER TABLE {SCHEMA}.agents FORCE ROW LEVEL SECURITY",
    # A row written by anything but the service (a planted row, an older writer) still gets a
    # seed; its key stays null, and ``oaf-agent-robots`` resolves it if it repeats a robot.
    f"ALTER TABLE {SCHEMA}.agents ALTER COLUMN avatar_seed "
    "SET DEFAULT 'rbt_' || left(replace(gen_random_uuid()::text, '-', ''), 16)",
    f"ALTER TABLE {SCHEMA}.agents ALTER COLUMN avatar_seed SET NOT NULL",
    f"ALTER TABLE {SCHEMA}.agents ADD COLUMN robot_key integer "
    "CHECK (robot_key IS NULL OR robot_key BETWEEN 0 AND 23039)",
    f"CREATE INDEX agents_live_robots ON {SCHEMA}.agents (tenant_id, robot_key) "
    "WHERE state <> 'deleted'",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
