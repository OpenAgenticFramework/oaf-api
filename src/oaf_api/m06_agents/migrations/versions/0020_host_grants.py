# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An agent's host grants (OpenAgenticFramework#55; contract M06, amendments of 2026-12-19).

* ``host_grants`` -- one row per (agent, host): a site the agent may reach beyond its frozen
  ``allowed_hosts``, stored when a person answers **Always for this agent** on a ``host_access``
  card. Who allowed it (always a person: ``add_host_grant`` takes a session only), when, and from
  which run. Not part of the version: adding one needs no republish, and removing one takes effect
  at the next run. ``host`` is a plain lowercase DNS name, never normalised; the service checks it
  with the kernel's ``check_host_name`` and the table refuses anything not already lowercase. Rows
  go with their agent (``ON DELETE CASCADE``).
* Written by M9 through ``add_host_grant`` (under the answering person's session) and removed by
  ``revokeAgentHostGrant``; listed by ``listAgentHostGrants``; read by the listener's
  ``get_frozen`` and ``get_test_snapshot``, which add the grants to the listed hosts M9 builds the
  box's routes from.
* Two policies, the shape ``agent_versions`` has. ``tenant_wall`` (every write) refuses a
  delegation, a ``job`` and a ``file_link``. ``tenant_read`` (reads alone) is the tenant's less a
  ``file_link``: whoever may read an agent's version may read its grants, **including the
  ``job`` a trigger firing runs under**, so a scheduled run gets its granted hosts. Without it the
  wall would quietly return no rows to that run and it would ask again, with nothing in any log.
* ``purge_tenant_rows`` is replaced in place to empty it too, under ``SET ROLE`` to its owner as
  M15's 0006 replaced M15's, so it keeps its owner and its grants.

Grants: the API login reads, inserts and deletes (a grant is never rewritten); the purge owner
reads and deletes, for the purge alone.
"""

from alembic import op

revision = "0020_host_grants"
down_revision = "0019_memory_by_key"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"
NO_FILE_LINK = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
NO_JOB = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job'"
TENANT = "tenant_id = (SELECT oaf.current_tenant())"
NO_DELEGATION_NO_JOB_NO_LINK = (
    f"{TENANT} AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    f"AND {NO_JOB} AND {NO_FILE_LINK}"
)
TENANT_NO_LINK = f"{TENANT} AND {NO_FILE_LINK}"

TABLES: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.host_grants (
        tenant_id uuid NOT NULL,
        agent_id uuid NOT NULL,
        host text NOT NULL CHECK (length(host) BETWEEN 1 AND 253 AND host = lower(host)),
        granted_by text NOT NULL CHECK (granted_by ~ '^usr_[0-9a-f]{{32}}$'),
        granted_at timestamptz NOT NULL DEFAULT now(),
        from_run_id text NOT NULL CHECK (length(from_run_id) BETWEEN 1 AND 80),
        PRIMARY KEY (tenant_id, agent_id, host),
        FOREIGN KEY (tenant_id, agent_id)
            REFERENCES {SCHEMA}.agents (tenant_id, id) ON DELETE CASCADE
    )
    """,
)

WALLS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.host_grants ENABLE ROW LEVEL SECURITY",
    f"ALTER TABLE {SCHEMA}.host_grants FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON {SCHEMA}.host_grants "
    f"USING ({NO_DELEGATION_NO_JOB_NO_LINK}) WITH CHECK ({NO_DELEGATION_NO_JOB_NO_LINK})",
    f"CREATE POLICY tenant_read ON {SCHEMA}.host_grants FOR SELECT USING ({TENANT_NO_LINK})",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.host_grants TO oaf_app",
    f"GRANT SELECT, DELETE ON {SCHEMA}.host_grants TO oaf_purge",
)

# The grace-end purge (ruling R16), children before their parents, now with the grants.
PURGE = """CREATE OR REPLACE FUNCTION m06_agents.purge_tenant_rows(p_tenant uuid)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m06_agents.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m06_agents.version_references r WHERE r.tenant_id = p_tenant;
  DELETE FROM m06_agents.agent_test_results r WHERE r.tenant_id = p_tenant;
  DELETE FROM m06_agents.agent_tests t WHERE t.tenant_id = p_tenant;
  DELETE FROM m06_agents.agent_test_snapshots s WHERE s.tenant_id = p_tenant;
  DELETE FROM m06_agents.notes n WHERE n.tenant_id = p_tenant;
  DELETE FROM m06_agents.knowledge_chunks c WHERE c.tenant_id = p_tenant;
  DELETE FROM m06_agents.knowledge_set_sources k WHERE k.tenant_id = p_tenant;
  DELETE FROM m06_agents.knowledge_sets k WHERE k.tenant_id = p_tenant;
  DELETE FROM m06_agents.knowledge_sources k WHERE k.tenant_id = p_tenant;
  DELETE FROM m06_agents.thread_messages m WHERE m.tenant_id = p_tenant;
  DELETE FROM m06_agents.threads t WHERE t.tenant_id = p_tenant;
  DELETE FROM m06_agents.edit_locks l WHERE l.tenant_id = p_tenant;
  DELETE FROM m06_agents.agent_versions v WHERE v.tenant_id = p_tenant;
  DELETE FROM m06_agents.host_grants g WHERE g.tenant_id = p_tenant;
  DELETE FROM m06_agents.agents a WHERE a.tenant_id = p_tenant;
END
$$"""

REPLACEMENT: tuple[str, ...] = (
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge",
    "SET ROLE oaf_purge",
    PURGE,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *WALLS, *GRANTS, *REPLACEMENT):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
