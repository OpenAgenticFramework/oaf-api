# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's ``purge_tenant_rows``, ahead of phase 3 (oaf-api#372).

The grace-end purge fails closed (oaf-api#368): a module with tenant rows and no purge definer keeps
the tenant claimed, for good, since nothing can remove those rows. The thin slice shipped
``agents``, ``agent_versions`` and ``edit_locks``, and slices 3 and 4 ``threads`` and
``thread_messages``, with no purge, so every workspace that ever made an agent could never be
purged. The contracts README's list A gives every module schema with tenant tables its own
``purge_tenant_rows``, owned and migrated by that module; this is M6's, brought forward from phase
3 Task 0 to the release that already has the tables. The guard pins it at phase 2 from this
revision (``_PURGE_AHEAD``), as it pins M5's.

**Owned by the purge owner** (ADR 0006 A3), for M4's reason: every table is ``FORCE`` row-level
security and the purge is a maintenance call with no tenant credential, so a body owned by the
table owner would match no row and report success. The purge owner bypasses the wall and holds
``SELECT, DELETE`` on this module's tenant tables alone.

**Fails closed.** It refuses with 42501 unless M2 has claimed the tenant's purge
(``oaf.tenant_purge_claimed``), and deletes ``WHERE tenant_id = p_tenant`` and nothing else.

**Who runs it.** The maintenance role, and the files-maintenance login that runs the grace-end
purge (oaf-api#402), each granted ``EXECUTE`` here, by the owner under the momentary grant
(oaf-api#21). The login's ``SELECT (tenant_id)`` from ``0004_files_maintenance_login`` stays: the
row check reads it whenever the definer is absent, on a database below this revision.
"""

from alembic import op

from oaf_api.db.guard.manifest import FILES_MAINTENANCE

revision = "0005_purge_tenant_rows"
down_revision = "0004_files_maintenance_login"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"
LOGIN = FILES_MAINTENANCE

# Every table of this module with a tenant_id column. The children would go with their agent by
# cascade; each is named anyway, children first, so the body says what it empties rather than
# relying on a constraint to say it.
PURGED_TABLES = ("agents", "agent_versions", "edit_locks", "threads", "thread_messages")

PURGE = """CREATE FUNCTION m06_agents.purge_tenant_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m06_agents.thread_messages m WHERE m.tenant_id = p_tenant;
  DELETE FROM m06_agents.threads t WHERE t.tenant_id = p_tenant;
  DELETE FROM m06_agents.edit_locks l WHERE l.tenant_id = p_tenant;
  DELETE FROM m06_agents.agent_versions v WHERE v.tenant_id = p_tenant;
  DELETE FROM m06_agents.agents a WHERE a.tenant_id = p_tenant;
END
$$"""

SIGNATURE = f"{SCHEMA}.purge_tenant_rows(uuid)"

# At module level, so the guard's attribution test can read them; see oaf/0008.
GRANTS: tuple[str, ...] = (
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    # The purge owner: this module's tenant rows, for its purge_tenant_rows alone. A
    # DELETE ... WHERE tenant_id needs SELECT on the column it reads.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_purge",
    "GRANT SELECT, DELETE ON "
    + ", ".join(f"{SCHEMA}.{t}" for t in PURGED_TABLES)
    + " TO oaf_purge",
)

# The momentary grant (oaf-api#21): ownership moves to the purge owner, which then grants EXECUTE
# itself, since a grant made while oaf_owner still owned the function would go with the ownership.
OWNERS: tuple[str, ...] = (
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge",
    f"ALTER FUNCTION {SIGNATURE} OWNER TO oaf_purge",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge",
    "SET ROLE oaf_purge",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_maint, {LOGIN}",
    "RESET ROLE",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (PURGE, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
