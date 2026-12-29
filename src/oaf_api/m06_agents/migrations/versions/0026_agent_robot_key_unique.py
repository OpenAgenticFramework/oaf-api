# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""No two live agents of a workspace draw the same robot: the database now says so.

* ``agents_robot_key_unique`` -- unique on ``(tenant_id, robot_key)`` over the live rows that have
  a key. A deleted agent frees its robot; a row with no key (the newer agents of a full workspace,
  or a row inserted outside the service) is left out.
* ``agents_live_robots`` stays. The read under the robot lock takes every live row of the
  workspace, the ones with no key included, which the partial unique index does not hold.

**It fails closed, and changes no robot.** The index cannot be made while two live agents share a
key. A live row with no key could share one without the index ever seeing it, so that refuses too,
except in a full workspace (20,928 live agents or more), where the API itself writes no key.
Revision ``0025_agent_robot_seed`` left the key of every existing row null, so an installation
that had agents then runs ``oaf-agent-robots --apply`` once, after its dry run, and migrates
again. Resolving the duplicates is not this revision's to do: it changes what people see, and
needs the installation owner's agreement.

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

#: ``robot_key.ROBOT_KEYS`` as it is at this revision (a test holds the two equal): a workspace
#: with this many live agents has no robot left, and its newer agents may keep a null key.
FULL_WORKSPACE = 20928

_REFUSE_UNLESS_UNIQUE = f"""
DO $$
DECLARE
    shared bigint;
    unkeyed bigint;
BEGIN
    SELECT count(*) INTO shared FROM (
        SELECT 1 FROM {SCHEMA}.agents
        WHERE state <> 'deleted' AND robot_key IS NOT NULL
        GROUP BY tenant_id, robot_key HAVING count(*) > 1
    ) AS duplicates;
    SELECT COALESCE(sum(n), 0) INTO unkeyed FROM (
        SELECT count(*) FILTER (WHERE robot_key IS NULL) AS n FROM {SCHEMA}.agents
        WHERE state <> 'deleted'
        GROUP BY tenant_id HAVING count(*) < {FULL_WORKSPACE}
    ) AS workspaces;
    IF shared > 0 OR unkeyed > 0 THEN
        RAISE EXCEPTION USING MESSAGE =
            'agent robots: they cannot be made unique yet (shared robots: ' || shared
            || ', live agents with no robot key: ' || unkeyed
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
