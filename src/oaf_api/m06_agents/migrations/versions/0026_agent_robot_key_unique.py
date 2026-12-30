# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""No two live agents of a workspace draw the same robot: the database now says so.

* ``agents_robot_key_unique`` -- unique on ``(tenant_id, robot_key)`` over the live rows that have
  a key. A deleted agent frees its robot.
* ``agents_live_robots`` stays. The read under the robot lock takes every live row of the
  workspace, the ones with no key included, which the partial unique index does not hold.

**It refuses only what the index could not hold**: two live agents of a workspace with one stored
key. It says which command resolves that, and changes no robot itself: a new robot is something a
person sees, and needs the installation owner's agreement.

**A row with no key is left as it is.** Revision ``0025_agent_robot_seed`` left the key of every
row there before null, and ``oaf-agent-robots --fill-keys`` writes the ones no two agents share.
A null key is outside the index but not outside the rule: under the robot lock the API computes
such a row's key from its seed and never chooses that robot again. Agents that already shared a
robot keep it until ``oaf-agent-robots --apply``.

**The count lifts the tenant wall**, as ``0025``'s backfill does: ``agents`` forces row-level
security on its owner too, so with the wall up the migrate login would count no row and pass.
``row_security = off`` makes a wall still up an error rather than zero rows. The check is SQL (a
``DO`` block), so the revision also renders offline; the lock ``ALTER TABLE`` takes holds until
the commit, so no row is written between the count and the index.
"""

from alembic import op

revision = "0026_agent_robot_key_unique"
down_revision = "0025_agent_robot_seed"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"

_REFUSE_UNLESS_UNIQUE = f"""
DO $$
DECLARE
    shared bigint;
BEGIN
    SELECT count(*) INTO shared FROM (
        SELECT 1 FROM {SCHEMA}.agents
        WHERE state <> 'deleted' AND robot_key IS NOT NULL
        GROUP BY tenant_id, robot_key HAVING count(*) > 1
    ) AS duplicates;
    IF shared > 0 THEN
        RAISE EXCEPTION USING MESSAGE =
            'agent robots: they cannot be made unique yet (shared robots: ' || shared
            || '). Run "oaf-agent-robots --dry-run" to count what would change, then '
            || '"oaf-agent-robots --apply" after the installation owner agrees, and migrate again.';
    END IF;
END $$
"""

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.agents NO FORCE ROW LEVEL SECURITY",
    "SET LOCAL row_security = off",
    _REFUSE_UNLESS_UNIQUE,
    "SET LOCAL row_security = on",
    f"ALTER TABLE {SCHEMA}.agents FORCE ROW LEVEL SECURITY",
    f"CREATE UNIQUE INDEX agents_robot_key_unique ON {SCHEMA}.agents (tenant_id, robot_key) "
    "WHERE state <> 'deleted' AND robot_key IS NOT NULL",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
